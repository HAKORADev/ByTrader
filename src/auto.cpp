// ByTrader — auto.cpp: drop/auto mode + the C API.
//
// Someone drops a .bytr onto bytrader.exe (or runs: bytrader "patch.bytr"):
// the tool resolves WHAT to patch under the folder where bytrader itself
// lives, validates every path by SHA-256 BEFORE touching anything, applies
// the patch, and skips cleanly if the target is already at the newest
// recorded version. If nothing can be resolved, it fails with a clear error.
//
// Resolution order (first hit wins):
//   roots:  --root argument > folder of the bytrader binary > CWD > folder
//           of the .bytr file
//   file kind: recorded names (may include subfolders), then their bare
//           basenames, then a recursive scan of the root for matching file
//           names; every candidate is hash-checked against the recorded
//           base/target states — the hash, not the name, decides.
//   folder kind: <root>/<recorded name>, then <root> itself; the folder
//           manifest hash decides.
#include "auto.hpp"
#include "bytr.hpp"
#include "settings.hpp"
#include "sha256.hpp"

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <map>
#include <set>
#include <tuple>
#include <vector>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <unistd.h>
#include <limits.h>
#endif

#include "bytrader.h"

namespace byt {
namespace fs = std::filesystem;

static const char* BT_VERSION = "ByTrader 1.1.1";

std::string exe_dir() {
    std::error_code ec;
    fs::path p;
#if defined(_WIN32)
    wchar_t buf[MAX_PATH + 2] = {};
    DWORD n = GetModuleFileNameW(nullptr, buf, MAX_PATH);
    if (n > 0 && n < MAX_PATH) p = fs::path(std::wstring(buf, size_t(n)));
#else
    char buf[PATH_MAX + 2] = {};
    ssize_t n = readlink("/proc/self/exe", buf, PATH_MAX);
    if (n > 0) p = fs::path(std::string(buf, size_t(n)));
#endif
    if (!p.empty() && fs::exists(p, ec))
        return fs::absolute(p.parent_path(), ec).string();
    return fs::current_path(ec).string();
}

// ---- parallel multi-file hashing (all cores) ----
#include "sha256.hpp"

static void sha_of_files_parallel(const std::vector<std::string>& paths,
                                  std::vector<std::array<u8, 32>>& out) {
    hash_files_parallel(paths, out);
}

static std::string norm(const fs::path& p) {
    std::error_code ec;
    fs::path a = fs::absolute(p, ec);
    std::string s = (ec ? p : a).lexically_normal().string();
    std::replace(s.begin(), s.end(), '\\', '/');
    while (s.size() > 1 && s.back() == '/') s.pop_back();
    return s;
}
// session-45: is dir inside a Program-Files-style install location? Windows
// checks both %ProgramFiles% and %ProgramFiles(x86)%; unix uses the classic
// system prefixes. In such a location bytrader does not quietly treat the
// cwd as a patch zone — it searches the install folder for matching
// siblings, and if nothing resolves it ASKS the user (need_input).
static bool is_program_files(const std::string& dir) {
    std::vector<std::string> prefixes;
#if defined(_WIN32)
    char buf[MAX_PATH + 2] = {};
    for (const char* var : {"ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"}) {
        DWORD n = GetEnvironmentVariableA(var, buf, MAX_PATH);
        if (n > 0 && n < MAX_PATH) prefixes.push_back(buf);
    }
#else
    prefixes = {"/usr", "/usr/local", "/opt"};
#endif
    std::string d = norm(fs::path(dir));
    for (auto& pre : prefixes) {
        std::string np = norm(fs::path(pre));
        if (np != "/" && d.rfind(np + "/", 0) == 0) return true;
    }
    return false;
}


// session-47 prune law: discovery NEVER walks "Program Files" (any case,
// both variants) or the tool's own install home — a patcher must not go
// trawling system install trees, and an exe at home must not scan itself.
static bool pruned_dir_name(const std::string& name) {
    std::string n;
    n.reserve(name.size());
    for (char c : name) n += char(std::tolower(static_cast<unsigned char>(c)));
    return n == "program files" || n == "program files (x86)";
}
static bool pruned_dir(const std::string& abs_norm_path) {
    if (pruned_dir_name(fs::path(abs_norm_path).filename().string()))
        return true;
    static const std::string home = exe_home();
    if (!home.empty() &&
        (abs_norm_path == home || abs_norm_path.rfind(home + "/", 0) == 0))
        return true;
    return false;
}

static bool sha_of_file(const std::string& path, u8 out[32]) {
    try {
        std::vector<u8> d = hash_file(path);  // streaming (session-45)
        memcpy(out, d.data(), 32);
        return true;
    } catch (...) {
        return false;
    }
}

// session-45 size pre-scan law: stat first, hash only plausible targets.
// The recursive scans surface many same-named files; hashing every one of
// them was the slow path. A file whose SIZE matches no recorded state can
// never classify, so it is skipped without touching its bytes.
static bool size_plausible(const std::string& path, const Bytr& b) {
    std::error_code ec;
    u64 sz = u64(fs::file_size(fs::path(path), ec));
    if (ec) return false;
    if (sz == b.base.size) return true;
    for (auto& t : b.targets)
        if (sz == t.desc.size) return true;
    return false;
}

enum { ST_BASE = 0, ST_MID = 1, ST_LAST = 2, ST_UNKNOWN = 3 };

static int classify_sha(const u8 sha[32], const Bytr& b, std::string* ver) {
    if (memcmp(sha, b.base.sha, 32) == 0) {
        if (ver) *ver = b.base.ver;
        return ST_BASE;
    }
    for (size_t i = 0; i < b.targets.size(); i++)
        if (memcmp(sha, b.targets[i].desc.sha, 32) == 0) {
            if (ver) *ver = b.targets[i].desc.ver;
            return i + 1 == b.targets.size() ? ST_LAST : ST_MID;
        }
    if (ver) ver->clear();
    return ST_UNKNOWN;
}

static std::string basename_of_str(const std::string& s) {
    return fs::path(s).filename().string();
}

// Candidate paths for a file-kind .bytr under one root, best first:
// recorded names (with subfolders), then bare basenames found recursively.
static std::vector<std::string> file_candidates(const Bytr& b,
                                                const std::string& root) {
    std::set<std::string> names;
    auto add_name = [&](const std::string& n) {
        if (!n.empty()) names.insert(n);
    };
    for (auto& t : b.targets) add_name(t.desc.name);
    add_name(b.base.name);
    std::set<std::string> bases;
    for (auto& n : names) {
        std::string bn = basename_of_str(n);
        if (!bn.empty()) bases.insert(bn);
    }

    std::vector<std::string> out;
    std::set<std::string> seen;
    auto push = [&](const fs::path& p) {
        std::string s = norm(p);
        if (!seen.count(s)) {
            seen.insert(s);
            out.push_back(s);
        }
    };

    // 1. recorded names, relative to the root
    std::error_code ec;
    for (auto& n : names) {
        fs::path c = fs::path(root) / fs::path(n);
        if (fs::is_regular_file(c, ec)) push(c);
    }

    // 2. recursive scan for matching basenames (never from a filesystem
    //    root: recorded names live inside an app folder, not at /)
    if (root != "/") {
        fs::recursive_directory_iterator it(
            fs::path(root), fs::directory_options::skip_permission_denied, ec),
            end;
        if (!ec) {
            size_t visited = 0;
            while (it != end && visited < 200000) {
                std::error_code e2;
                const fs::directory_entry& e = *it;
                if (e.is_directory(e2) &&
                    pruned_dir(norm(e.path())))
                    it.disable_recursion_pending();  // prune law
                else if (e.is_regular_file(e2) &&
                    bases.count(e.path().filename().string()))
                    push(e.path());
                it.increment(ec);
                if (ec) break;
                visited++;
            }
        }
    }
    return out;
}

// ---- session-46: content discovery --------------------------------
//
// Names are hints; the SHA-256 is the law. A file the user renamed, or a
// folder under a different name, still carries exactly the recorded bytes,
// so it can be found by hashing alone. Both discovery passes run only
// after the name-based candidates came up empty, and they inherit the
// existing ambiguity law: one match wins, several matches refuse.

struct Found {
    std::string path;
    int st;
    std::string ver;
};

// Files: walk the root, keep only files whose SIZE equals some recorded
// state (stat pre-scan — bytes are only read for plausible candidates),
// hash them on all cores, classify. NEVER from a filesystem root — same
// law as the name scan: recorded names live inside an app folder, and a
// walk of / or C:/ never terminates cleanly (procfs/sysfs keep yielding).
static bool is_fs_root(const std::string& dir) {
    std::error_code ec;
    fs::path p = fs::absolute(fs::path(dir), ec);
    fs::path par = p.parent_path();
    return par == p;  // / and X:/ have no parent distinct from themselves
}

static std::vector<Found> discover_files_by_hash(const Bytr& b,
                                                 const std::string& root) {
    std::vector<Found> out;
    if (is_fs_root(root)) return out;
    std::error_code ec;
    fs::recursive_directory_iterator it(
        fs::path(root), fs::directory_options::skip_permission_denied, ec),
        end;
    if (ec) return out;
    std::vector<std::string> plaus;
    size_t visited = 0;
    while (it != end && visited < 200000) {
        std::error_code e2;
        const fs::directory_entry& e = *it;
        std::string p = norm(e.path());
        if (e.is_directory(e2) && pruned_dir(p))
            it.disable_recursion_pending();  // prune law
        else if (e.is_regular_file(e2) && size_plausible(p, b)) plaus.push_back(p);
        it.increment(ec);
        if (ec) break;
        visited++;
    }
    std::vector<std::array<u8, 32>> digs;
    sha_of_files_parallel(plaus, digs);
    for (size_t i = 0; i < plaus.size(); i++) {
        std::string ver;
        int s = classify_sha(digs[i].data(), b, &ver);
        if (s != ST_UNKNOWN) out.push_back({plaus[i], s, ver});
    }
    return out;
}

// One stat-only pass recording every directory's recursive byte total
// (each file is visited exactly once, its size attributed to ancestors).
// statted is a HARD cap: entry returns early once the walk has seen enough
// (a discovery pass must never grind through a huge tree it cannot help).
static u64 dir_total(const fs::path& d, std::map<std::string, u64>* out,
                     size_t& statted, size_t depth) {
    if (statted >= 500000) return 0;
    u64 total = 0;
    std::error_code ec;
    fs::directory_iterator it(
        d, fs::directory_options::skip_permission_denied, ec), end;
    if (ec) return 0;
    for (; it != end; it.increment(ec)) {
        if (ec) break;
        std::error_code e2;
        const fs::directory_entry& e = *it;
        if (e.is_directory(e2) && depth < 32) {
            if (pruned_dir(norm(e.path()))) continue;  // prune law
            total += dir_total(e.path(), out, statted, depth + 1);
        } else if (e.is_regular_file(e2)) {
            u64 sz = u64(fs::file_size(e.path(), e2));
            if (!e2) {
                total += sz;
                statted++;
            }
        }
    }
    if (out) (*out)[norm(d)] = total;
    return total;
}

// Folders: renaming a folder does not change its manifest hash (the
// recorded paths are relative to the folder itself), so the manifest still
// classifies. Only folders whose total byte size equals a recorded state
// get their manifest hashed — reading bytes is the expensive part.
static std::vector<Found> discover_folders_by_hash(const Bytr& b,
                                                   const std::string& root,
                                                   bool include_root) {
    std::vector<Found> out;
    if (is_fs_root(root)) return out;
    std::set<u64> sizes;
    sizes.insert(b.base.size);
    for (auto& t : b.targets) sizes.insert(t.desc.size);
    sizes.erase(0);
    if (sizes.empty()) return out;

    std::map<std::string, u64> totals;
    size_t statted = 0;
    dir_total(fs::path(root), &totals, statted, 0);

    std::string rn = norm(fs::path(root));
    size_t hashed = 0;
    for (auto& kv : totals) {
        if (kv.first == rn && !include_root) continue;
        if (!sizes.count(kv.second)) continue;
        if (hashed >= 64) break;
        hashed++;
        std::vector<u8> lsha = folder_manifest_hash(kv.first);
        std::string ver;
        int s = classify_sha(lsha.data(), b, &ver);
        if (s != ST_UNKNOWN) out.push_back({kv.first, s, ver});
    }
    return out;
}

// appended to success messages when the target was found by content
static std::string note_content(const std::string& msg, bool by_content) {
    return by_content
               ? msg + " (target found by content — its name differs from "
                       "the one recorded in the patch)"
               : msg;
}

static AutoResult fill_counts(AutoResult r, const ResultPaths& rp) {
    r.written = int(rp.written.size());
    r.deleted = int(rp.deleted.size());
    r.kept = int(rp.kept.size());
    r.unknown = int(rp.unknown.size());
    return r;
}

// session-45: the "point me at it" prompt builder. Tells the user exactly
// what to drop: folder name (folder kind) or file name + size + hash prefix
// (file kind). The hash stays the truth — the path is only a search hint.
static void build_need_input(AutoResult& r, const Bytr& b, bool mismatch_note,
                             const std::string& seen) {
    char buf[512];
    std::string ask;
    if (b.kind == 1) {
        std::string nm = b.base.name;
        snprintf(buf, sizeof buf,
                 "This patch expects a folder named \"%s\" (or its already-"
                 "updated form). %s%s\n"
                 "Type or paste the folder that CONTAINS it and press Enter> ",
                 nm.c_str(),
                 mismatch_note ? "The folder I found does not match the "
                                 "recorded state. " : "",
                 seen.empty() ? "" : (std::string("(looked at: ") + seen + ") ").c_str());
        ask = buf;
    } else {
        const Desc* d = b.targets.empty() ? &b.base : &b.targets.back().desc;
        snprintf(buf, sizeof buf,
                 "This patch expects a file named \"%s\" (%s bytes, hash %s). "
                 "%s%s\n"
                 "Type or paste the FOLDER that contains it and press Enter> ",
                 d->name.c_str(), hsize(d->size).c_str(),
                 hash_disp16(d->sha).c_str(),
                 mismatch_note ? "The file I found has different content. " : "",
                 seen.empty() ? "" : (std::string("(looked at: ") + seen + ") ").c_str());
        ask = buf;
    }
    r.need_input = true;
    r.prompt = ask;
}

AutoResult auto_apply(const std::string& bytr_path,
                      const std::string& root_override, bool dry_run,
                      bool force_kw) {
    AutoResult r;
    r.dry_run = dry_run;
    try {
        Bytr b = parse(bytr_path);
        r.kind = b.kind == 1 ? 1 : 0;
        // session-47: content matching is OPT-IN — the trailing `force`
        // keyword or settings.ini `force = on` unlocks it
        bool force = force_kw || settings().force;

        // ---- roots, best first. An explicit root override scopes the whole
        // search to that root only.
        std::vector<std::string> roots;
        std::set<std::string> rseen;
        auto add_root = [&](const std::string& x) {
            if (x.empty()) return;
            std::error_code ec;
            if (!fs::is_directory(fs::path(x), ec)) return;
            std::string s = norm(fs::path(x));
            if (!rseen.count(s)) {
                rseen.insert(s);
                roots.push_back(s);
            }
        };
        bool scoped = !root_override.empty();
        if (scoped) {
            // explicit root: the caller knows where to look — hint ignored
            add_root(root_override);
        } else {
            // drop-zone order: bytrader's own folder first (the classic
            // "put me next to the game" flow), then the v2 origin hint
            // (same-machine apply), then cwd/bytr-folder when NOT inside a
            // Program-Files-style install location (session-45 law: never
            // quietly treat a random cwd as a patch zone from Program Files)
            add_root(exe_dir());
            if (!b.root_hint.empty()) {
                std::error_code ec;
                if (fs::exists(fs::path(b.root_hint), ec))
                    add_root(b.root_hint);
            }
            if (!is_program_files(exe_dir())) {
                add_root(fs::current_path().string());
                add_root(fs::path(bytr_path).parent_path().string());
            }
        }
        if (roots.empty()) {
            r.error = "no usable root folder found (give one: bytrader \"" +
                      bytr_path + "\" root \"dir\")";
            return r;
        }
        r.root = roots.front();

        if (b.kind == 0) {
            // ---------------- file patch ----------------
            // Roots are tried in priority order (exe folder first): the
            // first root that yields exactly one hash-known match wins.
            // Ambiguity only counts within a single root.
            std::string what;
            int st = ST_UNKNOWN;
            std::string from_ver;
            std::string mismatch_note;
            std::string seen_unknown;
            bool found_by_content = false;
            for (auto& root : roots) {
                std::vector<std::string> cands = file_candidates(b, root);
                // size pre-scan: hash only plausible targets (session-45)
                std::vector<std::string> to_hash;
                for (auto& c : cands)
                    if (size_plausible(c, b)) to_hash.push_back(c);
                // parallel hashing across all cores (session-45)
                std::vector<std::array<u8, 32>> digs;
                sha_of_files_parallel(to_hash, digs);
                std::vector<std::tuple<std::string, int, std::string>> known;
                std::string first_unknown;
                for (size_t i = 0; i < to_hash.size(); i++) {
                    std::string ver;
                    int s = classify_sha(digs[i].data(), b, &ver);
                    if (s != ST_UNKNOWN) known.push_back({to_hash[i], s, ver});
                    else if (first_unknown.empty()) { first_unknown = to_hash[i]; seen_unknown = to_hash[i]; }
                }
                if (known.size() > 1) {
                    r.error = "ambiguous: " + std::to_string(known.size()) +
                              " files match the recorded states under " + root +
                              " (" + std::get<0>(known[0]) + ", " +
                              std::get<0>(known[1]) + ", ...) — patch them one "
                              "at a time";
                    return r;
                }
                if (known.size() == 1) {
                    what = std::get<0>(known[0]);
                    st = std::get<1>(known[0]);
                    from_ver = std::get<2>(known[0]);
                    break;
                }
                if (!first_unknown.empty() && mismatch_note.empty())
                    mismatch_note = "found " + first_unknown + " but its "
                                    "content matches neither the base nor any "
                                    "target recorded in this .bytr — refusing";
            }
            if (what.empty()) {
                // session-46 content discovery: a renamed file (or a copy
                // under another name elsewhere in the root) still matches
                // its recorded SHA-256 — find it without the name.
                // session-47: content matching is OPT-IN — without `force`
                // the match is reported and LEFT UNTOUCHED.
                for (auto& root : roots) {
                    std::vector<Found> f = discover_files_by_hash(b, root);
                    if (!f.empty() && !force) {
                        r.error = "content matching is opt-in: " +
                                  std::to_string(f.size()) +
                                  " file(s) under " + root +
                                  " match this patch by content — run the "
                                  "command again ending with the keyword "
                                  "force (or set force = on in settings.ini)";
                        return r;
                    }
                    if (f.size() > 1) {
                        r.error = "ambiguous: " + std::to_string(f.size()) +
                                  " files match the recorded states under " +
                                  root + " (" + f[0].path + ", " + f[1].path +
                                  ", ...) — patch them one at a time";
                        return r;
                    }
                    if (f.size() == 1) {
                        what = f[0].path;
                        st = f[0].st;
                        from_ver = f[0].ver;
                        found_by_content = true;
                        break;
                    }
                }
            }
            if (what.empty()) {
                std::string nm = b.targets.empty()
                                     ? b.base.name
                                     : b.targets.back().desc.name;
                if (!mismatch_note.empty())
                    r.error = mismatch_note;
                else
                    r.error = "nothing to patch: no file named \"" + nm +
                              "\" found under " + r.root +
                              " (put bytrader in the app folder, or give a "
                              "root: bytrader \"" + bytr_path +
                              "\" root \"dir\")";
                build_need_input(r, b, !mismatch_note.empty(), seen_unknown);
                return r;
            }
            r.what = what;
            r.state = st;
            r.from_ver = from_ver;

            const Target& last = b.targets.back();
            if (r.state == ST_LAST) {
                r.already_latest = true;
                r.from_ver = r.to_ver = last.desc.ver;
                r.message = note_content(
                    "already at the latest version" +
                        std::string(last.desc.ver.empty()
                                        ? ""
                                        : " (" + last.desc.ver + ")") +
                        " — nothing to do",
                    found_by_content);
                r.ok = true;
                return r;
            }
            if (r.state == ST_MID) {
                if (!b.has_down) {
                    r.error = "your file is at an intermediate version (" +
                              (r.from_ver.empty() ? "unnamed" : r.from_ver) +
                              "); this .bytr carries no downgrade delta to "
                              "step back to the base before updating";
                    return r;
                }
                if (dry_run) {
                    r.to_ver = last.desc.ver;
                    r.message = note_content(
                        "would update: " +
                            (r.from_ver.empty() ? "intermediate state"
                                                : r.from_ver) +
                            " -> base -> " +
                            (last.desc.ver.empty() ? "latest" : last.desc.ver),
                        found_by_content);
                    r.ok = true;
                    return r;
                }
                ResultPaths rp = apply(b, bytr_path, r.what, 2, "");
                r = fill_counts(r, rp);
                rp = apply(b, bytr_path, r.what, 1, last.desc.ver);
                int w = int(rp.written.size()), d = int(rp.deleted.size()),
                    k = int(rp.kept.size()), u = int(rp.unknown.size());
                r.written += w;
                r.deleted += d;
                r.kept += k;
                r.unknown += u;
                r.state = ST_LAST;
                r.to_ver = last.desc.ver;
                r.message = note_content(
                    "updated: " +
                        (r.from_ver.empty() ? "intermediate state"
                                            : r.from_ver) +
                        " -> " + (last.desc.ver.empty() ? "latest"
                                                       : last.desc.ver),
                    found_by_content);
                r.ok = true;
                return r;
            }
            // ST_BASE
            if (dry_run) {
                r.to_ver = last.desc.ver;
                r.message = note_content(
                    "would patch: " +
                        (b.base.ver.empty() ? "base" : b.base.ver) + " -> " +
                        (last.desc.ver.empty() ? "latest" : last.desc.ver),
                    found_by_content);
                r.ok = true;
                return r;
            }
            ResultPaths rp = apply(b, bytr_path, r.what, 1, last.desc.ver);
            r = fill_counts(r, rp);
            r.to_ver = last.desc.ver;
            r.message = note_content(
                "patched: " + (b.base.ver.empty() ? "base" : b.base.ver) +
                    " -> " +
                    (last.desc.ver.empty() ? "latest" : last.desc.ver),
                found_by_content);
            r.ok = true;
            return r;
        }

        // ---------------- folder patch ----------------
        // Candidate folders, best first, PER ROOT (roots in priority order;
        // the first root that yields a hash-known folder wins):
        //   1. <root>/<base name>    the folder to be updated
        //   2. <root> itself — only for the deliberate roots (override or the
        //      bytrader binary's own folder) and only when its own name
        //      matches a recorded name ("bytrader dropped INSIDE the app
        //      folder"; never a bare cwd like /)
        //   3. <root>/<target names> already-updated folders
        std::string base_nm = b.base.name;
        std::string exe_root = norm(fs::path(exe_dir()));
        std::string what;
        std::string ver;
        int st = ST_UNKNOWN;
        bool have_state = false;
        bool found_by_content_folder = false;
        std::string fallback;
        for (auto& root : roots) {
            std::vector<std::string> dir_cands;
            std::set<std::string> dseen;
            auto push_dir = [&](const std::string& c) {
                std::error_code ec;
                if (c.empty() || dseen.count(c)) return;
                if (!fs::is_directory(fs::path(c), ec)) return;
                dseen.insert(c);
                dir_cands.push_back(norm(fs::path(c)));
            };
            if (!base_nm.empty())
                push_dir((fs::path(root) / fs::path(base_nm)).string());
            std::string rb = basename_of_str(root);
            bool deliberate = scoped || root == exe_root;
            if (deliberate && !rb.empty()) {
                if (rb == base_nm) push_dir(root);
                for (auto& t : b.targets)
                    if (t.desc.name == rb) push_dir(root);
            }
            for (auto& t : b.targets)
                if (!t.desc.name.empty())
                    push_dir((fs::path(root) / fs::path(t.desc.name)).string());
            for (auto& c : dir_cands) {
                std::vector<u8> lsha = folder_manifest_hash(c);
                std::string v;
                int s = classify_sha(lsha.data(), b, &v);
                if (s != ST_UNKNOWN) {
                    what = c;
                    st = s;
                    ver = v;
                    have_state = true;
                    break;
                }
                if (fallback.empty()) fallback = c;
            }
            if (have_state) break;
        }
        if (what.empty()) {
            // session-46 content discovery: a renamed folder keeps its
            // manifest hash — find it under the roots without the name.
            // session-47: opt-in — refuse without `force`, untouched.
            bool folder_by_content = false;
            for (auto& root : roots) {
                bool deliberate = scoped || root == exe_root;
                std::vector<Found> f =
                    discover_folders_by_hash(b, root, deliberate);
                if (!f.empty() && !force) {
                    r.error = "content matching is opt-in: " +
                              std::to_string(f.size()) +
                              " folder(s) under " + root +
                              " match this patch by content — run the "
                              "command again ending with the keyword "
                              "force (or set force = on in settings.ini)";
                    return r;
                }
                if (f.size() > 1) {
                    r.error = "ambiguous: " + std::to_string(f.size()) +
                              " folders match the recorded states under " +
                              root + " (" + f[0].path + ", " + f[1].path +
                              ", ...) — patch them one at a time";
                    return r;
                }
                if (f.size() == 1) {
                    what = f[0].path;
                    st = f[0].st;
                    ver = f[0].ver;
                    have_state = true;
                    folder_by_content = true;
                    break;
                }
            }
            found_by_content_folder = folder_by_content;
        }
        if (what.empty()) what = fallback;
        if (what.empty()) {
            std::string nm = b.targets.empty() ? b.base.name
                                               : b.targets.back().desc.name;
            r.error = "nothing to patch: no folder named \"" + nm +
                      "\" found under " + r.root +
                      " (put bytrader in the app folder, or give a root)";
            build_need_input(r, b, false, "");
            return r;
        }
        r.what = what;
        const Target& last = b.targets.back();

        if (!have_state) {
            // partial/modified folder: hash-gated per-file apply still works
            if (dry_run) {
                r.message = "folder state is modified or partial; a real run "
                            "patches recognized files only, everything else "
                            "is left untouched";
                r.ok = true;
                return r;
            }
            ResultPaths rp = apply(b, bytr_path, what, 0, "");
            r = fill_counts(r, rp);
            if (rp.written.empty() && rp.deleted.empty() && rp.kept.empty()) {
                r.error = "folder " + what +
                          " shares no recognized content with this .bytr — "
                          "nothing was touched";
                return r;
            }
            r.state = ST_UNKNOWN;
            r.to_ver = last.desc.ver;
            if (r.written == 0 && r.deleted == 0 && r.kept > 0) {
                r.already_latest = true;
                r.message = "already at the latest version (folder carries "
                            "extra or modified files; recognized content is "
                            "current) — nothing to do";
            } else {
                r.message = "patched recognized files only (folder state is "
                            "modified) -> " +
                            (last.desc.ver.empty() ? "latest" : last.desc.ver);
            }
            r.ok = true;
            return r;
        }

        r.from_ver = ver;
        if (st == ST_LAST) {
            r.already_latest = true;
            r.state = ST_LAST;
            r.to_ver = last.desc.ver;
            r.message = note_content(
                "already at the latest version" +
                    std::string(last.desc.ver.empty() ? ""
                                                      : " (" + last.desc.ver + ")") +
                    " — nothing to do",
                found_by_content_folder);
            r.ok = true;
            return r;
        }
        if (st == ST_MID) {
            if (!b.has_down) {
                r.error = "folder is at an intermediate version (" +
                          (ver.empty() ? "unnamed" : ver) +
                          "); this .bytr carries no downgrade delta";
                return r;
            }
            if (dry_run) {
                r.message = note_content(
                    "would update folder: " + ver + " -> base -> " +
                        (last.desc.ver.empty() ? "latest" : last.desc.ver),
                    found_by_content_folder);
                r.ok = true;
                return r;
            }
            ResultPaths rp = apply(b, bytr_path, what, 2, "");
            r = fill_counts(r, rp);
            rp = apply(b, bytr_path, what, 1, last.desc.ver);
            r.written += int(rp.written.size());
            r.deleted += int(rp.deleted.size());
            r.kept += int(rp.kept.size());
            r.unknown += int(rp.unknown.size());
            r.state = ST_LAST;
            r.to_ver = last.desc.ver;
            r.message = note_content(
                "folder updated: " + ver + " -> " +
                    (last.desc.ver.empty() ? "latest" : last.desc.ver),
                found_by_content_folder);
            r.ok = true;
            return r;
        }
        // ST_BASE
        if (dry_run) {
            r.message = note_content(
                "would patch folder: " +
                    (b.base.ver.empty() ? "base" : b.base.ver) + " -> " +
                    (last.desc.ver.empty() ? "latest" : last.desc.ver),
                found_by_content_folder);
            r.ok = true;
            return r;
        }
        ResultPaths rp = apply(b, bytr_path, what, 1, last.desc.ver);
        r = fill_counts(r, rp);
        r.to_ver = last.desc.ver;
        r.message = note_content(
            "folder patched: " +
                (b.base.ver.empty() ? "base" : b.base.ver) + " -> " +
                (last.desc.ver.empty() ? "latest" : last.desc.ver),
            found_by_content_folder);
        r.ok = true;
        return r;
    } catch (const std::exception& e) {
        r.error = e.what();
        return r;
    }
}

}  // namespace byt

// ------------------------------------------------------------------ C API

using namespace byt;

static void copy_str(char* dst, size_t cap, const std::string& src) {
    if (cap == 0) return;
    size_t n = std::min(src.size(), cap - 1);
    memcpy(dst, src.data(), n);
    dst[n] = '\0';
}

extern "C" int bt_apply_auto(const char* bytr_path, const char* root_dir,
                             int dry_run, bt_auto_result* out) {
    if (!out) return -1;
    memset(out, 0, sizeof(*out));
    if (!bytr_path || !*bytr_path) {
        out->ok = 0;
        copy_str(out->error, sizeof(out->error), "bytr_path is NULL/empty");
        return 1;
    }
    AutoResult r = auto_apply(bytr_path, root_dir ? root_dir : "", dry_run != 0,
                              false);
    out->ok = r.ok ? 1 : 0;
    out->already_latest = r.already_latest ? 1 : 0;
    out->dry_run = r.dry_run ? 1 : 0;
    out->state = r.state;
    out->kind = r.kind;
    out->written = r.written;
    out->deleted = r.deleted;
    out->kept = r.kept;
    out->unknown = r.unknown;
    copy_str(out->what, sizeof(out->what), r.what);
    copy_str(out->root, sizeof(out->root), r.root);
    copy_str(out->from_ver, sizeof(out->from_ver), r.from_ver);
    copy_str(out->to_ver, sizeof(out->to_ver), r.to_ver);
    copy_str(out->error, sizeof(out->error), r.error);
    return r.ok ? 0 : 1;
}

extern "C" const char* bt_version_string(void) {
    return BT_VERSION;
}
