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
#include "sha256.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <filesystem>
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

static const char* BT_VERSION = "ByTrader 1.0";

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

static std::string norm(const fs::path& p) {
    std::error_code ec;
    fs::path a = fs::absolute(p, ec);
    std::string s = (ec ? p : a).lexically_normal().string();
    std::replace(s.begin(), s.end(), '\\', '/');
    while (s.size() > 1 && s.back() == '/') s.pop_back();
    return s;
}

static bool sha_of_file(const std::string& path, u8 out[32]) {
    try {
        std::vector<u8> d = read_file(path);
        Sha256 s;
        s.update(d.data(), d.size());
        s.finish(out);
        return true;
    } catch (...) {
        return false;
    }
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
                if (e.is_regular_file(e2) &&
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

static AutoResult fill_counts(AutoResult r, const ResultPaths& rp) {
    r.written = int(rp.written.size());
    r.deleted = int(rp.deleted.size());
    r.kept = int(rp.kept.size());
    r.unknown = int(rp.unknown.size());
    return r;
}

AutoResult auto_apply(const std::string& bytr_path,
                      const std::string& root_override, bool dry_run) {
    AutoResult r;
    r.dry_run = dry_run;
    try {
        Bytr b = parse(bytr_path);
        r.kind = b.kind == 1 ? 1 : 0;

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
        if (scoped) add_root(root_override);
        if (!scoped) {
            add_root(exe_dir());
            add_root(fs::current_path().string());
            add_root(fs::path(bytr_path).parent_path().string());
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
            for (auto& root : roots) {
                std::vector<std::string> cands = file_candidates(b, root);
                std::vector<std::tuple<std::string, int, std::string>> known;
                std::string first_unknown;
                for (auto& c : cands) {
                    u8 sha[32];
                    if (!sha_of_file(c, sha)) continue;
                    std::string ver;
                    int s = classify_sha(sha, b, &ver);
                    if (s != ST_UNKNOWN) known.push_back({c, s, ver});
                    if (first_unknown.empty() && s == ST_UNKNOWN)
                        first_unknown = c;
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
                return r;
            }
            r.what = what;
            r.state = st;
            r.from_ver = from_ver;

            const Target& last = b.targets.back();
            if (r.state == ST_LAST) {
                r.already_latest = true;
                r.from_ver = r.to_ver = last.desc.ver;
                r.message = "already at the latest version" +
                            std::string(last.desc.ver.empty() ? ""
                                                              : " (" + last.desc.ver + ")") +
                            " — nothing to do";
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
                    r.message = "would update: " +
                                (r.from_ver.empty() ? "intermediate state"
                                                    : r.from_ver) +
                                " -> base -> " +
                                (last.desc.ver.empty() ? "latest" : last.desc.ver);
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
                r.message = "updated: " +
                            (r.from_ver.empty() ? "intermediate state"
                                                : r.from_ver) +
                            " -> " + (last.desc.ver.empty() ? "latest"
                                                            : last.desc.ver);
                r.ok = true;
                return r;
            }
            // ST_BASE
            if (dry_run) {
                r.to_ver = last.desc.ver;
                r.message = "would patch: " +
                            (b.base.ver.empty() ? "base" : b.base.ver) + " -> " +
                            (last.desc.ver.empty() ? "latest" : last.desc.ver);
                r.ok = true;
                return r;
            }
            ResultPaths rp = apply(b, bytr_path, r.what, 1, last.desc.ver);
            r = fill_counts(r, rp);
            r.to_ver = last.desc.ver;
            r.message = "patched: " +
                        (b.base.ver.empty() ? "base" : b.base.ver) + " -> " +
                        (last.desc.ver.empty() ? "latest" : last.desc.ver);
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
        if (what.empty()) what = fallback;
        if (what.empty()) {
            std::string nm = b.targets.empty() ? b.base.name
                                               : b.targets.back().desc.name;
            r.error = "nothing to patch: no folder named \"" + nm +
                      "\" found under " + r.root +
                      " (put bytrader in the app folder, or give a root)";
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
            r.message = "already at the latest version" +
                        std::string(last.desc.ver.empty() ? ""
                                                          : " (" + last.desc.ver + ")") +
                        " — nothing to do";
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
                r.message = "would update folder: " + ver + " -> base -> " +
                            (last.desc.ver.empty() ? "latest" : last.desc.ver);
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
            r.message = "folder updated: " + ver + " -> " +
                        (last.desc.ver.empty() ? "latest" : last.desc.ver);
            r.ok = true;
            return r;
        }
        // ST_BASE
        if (dry_run) {
            r.message = "would patch folder: " +
                        (b.base.ver.empty() ? "base" : b.base.ver) + " -> " +
                        (last.desc.ver.empty() ? "latest" : last.desc.ver);
            r.ok = true;
            return r;
        }
        ResultPaths rp = apply(b, bytr_path, what, 1, last.desc.ver);
        r = fill_counts(r, rp);
        r.to_ver = last.desc.ver;
        r.message = "folder patched: " +
                    (b.base.ver.empty() ? "base" : b.base.ver) + " -> " +
                    (last.desc.ver.empty() ? "latest" : last.desc.ver);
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
    AutoResult r = auto_apply(bytr_path, root_dir ? root_dir : "", dry_run != 0);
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
