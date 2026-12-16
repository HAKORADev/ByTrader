// ByTrader — bytr2.cpp: .bytr parsing, info, applying (second half).
#include "bytr.hpp"
#include "sha256.hpp"
#include "delta.hpp"
#include "lzma2.hpp"
#include "parallel.hpp"

#include <cstdio>
#include <cstring>
#include <filesystem>
#include <map>
#include <set>

namespace byt {
namespace fs = std::filesystem;

// ------------------------------------------------------------------ parse

Bytr parse(const std::string& path) {
    std::vector<u8> d = read_file(path);
    Bytr b;
    b.file_size = u64(d.size());
    if (d.size() < 12 || d[0] != 'B' || d[1] != 'Y' || d[2] != 'T' || d[3] != 'R')
        throw Fail("not a .bytr file (bad magic): " + path);
    if (d[4] != 1 && d[4] != 2)
        throw Fail("unsupported .bytr version: " + std::to_string(d[4]));
    b.kind = d[5];
    if (b.kind > 1) throw Fail("bad kind byte in: " + path);
    b.compressed = (d[6] & 1) != 0;
    b.has_up = (d[6] & 2) != 0;
    b.has_down = (d[6] & 4) != 0;
    b.format_version = d[4];
    u32 n = r_u32(d.data() + 8);
    size_t o = 12;
    if (d[4] >= 2) {
        // v2: full path hint from the disk root to the patched item's folder
        b.root_hint = r_str(d.data(), o, d.size());
    }
    r_desc(d.data(), o, d.size(), b.base);
    for (u32 i = 0; i < n; i++) {
        Target t;
        r_desc(d.data(), o, d.size(), t.desc);
        if (o + 58 > d.size()) throw Fail("bytr: header truncated (target)");
        t.has_up = d[o] != 0;
        t.has_down = d[o + 1] != 0;
        o += 2;
        t.up_ofs = r_u64(d.data() + o);
        t.up_len = r_u64(d.data() + o + 8);
        t.up_raw = r_u64(d.data() + o + 16);
        t.dn_ofs = r_u64(d.data() + o + 24);
        t.dn_len = r_u64(d.data() + o + 32);
        t.dn_raw = r_u64(d.data() + o + 40);
        t.entry_count = r_u32(d.data() + o + 48);
        o += 52;
        if (t.up_ofs + t.up_len > d.size() || t.dn_ofs + t.dn_len > d.size())
            throw Fail("bytr: payload offsets out of range in: " + path);
        b.targets.push_back(t);
    }
    return b;
}

std::string info_string(const Bytr& b, const std::string& path) {
    char buf[256];
    std::string r;
    snprintf(buf, sizeof buf, "file        : %s (%s)\n", path.c_str(),
             byt::hsize(b.file_size).c_str());
    r += buf;
    snprintf(buf, sizeof buf, "format      : BYTR v%u | kind=%s | payloads=%s\n",
             unsigned(b.format_version), b.kind == 1 ? "folder" : "file",
             b.compressed ? "LZMA2-9" : "raw");
    r += buf;
    if (!b.root_hint.empty()) {
        snprintf(buf, sizeof buf, "origin      : %s (path hint — the SHA-256 decides)\n",
                 b.root_hint.c_str());
        r += buf;
    }
    snprintf(buf, sizeof buf, "directions  : %s%s%s\n", b.has_up ? "up " : "",
             b.has_down ? "down " : "", (!b.has_up && !b.has_down) ? "(none)" : "");
    r += buf;
    snprintf(buf, sizeof buf, "base        : name=\"%s\" ver=\"%s\" size=%s sha=%s\n",
             b.base.name.c_str(), b.base.ver.c_str(),
             hsize(b.base.size).c_str(), hash_disp16(b.base.sha).c_str());
    r += buf;
    snprintf(buf, sizeof buf, "targets     : %llu\n", (unsigned long long)b.targets.size());
    r += buf;
    int idx = 1;
    for (auto& t : b.targets) {
        snprintf(buf, sizeof buf,
                 "  [%d] name=\"%s\" ver=\"%s\" size=%s sha=%s entries=%u\n",
                 idx++, t.desc.name.c_str(), t.desc.ver.c_str(),
                 hsize(t.desc.size).c_str(), hash_disp16(t.desc.sha).c_str(),
                 t.entry_count);
        r += buf;
        if (t.has_up)
            snprintf(buf, sizeof buf, "      up   delta: %s (raw %s)\n",
                     hsize(t.up_len).c_str(), hsize(t.up_raw).c_str()),
                r += buf;
        if (t.has_down)
            snprintf(buf, sizeof buf, "      down delta: %s (raw %s)\n",
                     hsize(t.dn_len).c_str(), hsize(t.dn_raw).c_str()),
                r += buf;
    }
    return r;
}

// ------------------------------------------------------------------ apply

namespace {

struct Loaded {
    std::vector<u8> blob;  // decompressed payload
};

Loaded load_blob(const Bytr& b, const std::vector<u8>& data, const Target& t,
                 bool down) {
    u64 ofs = down ? t.dn_ofs : t.up_ofs;
    u64 len = down ? t.dn_len : t.up_len;
    Loaded l;
    l.blob = blob_decode(b, data.data() + ofs, len);
    return l;
}

std::string tmp_name(const std::string& p) { return p + ".bytrtmp"; }

void atomic_replace(const std::string& tmp, const std::string& dst) {
    std::error_code ec;
    fs::rename(fs::path(tmp), fs::path(dst), ec);
    if (ec) {
        fs::remove(fs::path(dst), ec);
        fs::rename(fs::path(tmp), fs::path(dst), ec);
        if (ec) throw Fail("cannot replace: " + dst + " (" + ec.message() + ")");
    }
}

// ---- file mode ----

void apply_file(const Bytr& b, const std::vector<u8>& data, const std::string& what,
                int force, const std::string& want_version, ResultPaths& rp) {
    // session-45 RAM law: the file never enters memory whole. Hash it
    // streaming; the delta runs base-on-disk -> temp-on-disk with a running
    // digest; only the (small) ops blob lives in RAM.
    std::vector<u8> cur_h = hash_file(what);
    u8 cur_sha[32];
    memcpy(cur_sha, cur_h.data(), 32);

    // choose direction + target
    bool down = force == 2;
    if (force == 0) {
        bool is_base = memcmp(cur_sha, b.base.sha, 32) == 0;
        bool is_target = false;
        for (auto& t : b.targets)
            if (memcmp(cur_sha, t.desc.sha, 32) == 0) { is_target = true; break; }
        if (is_base) down = false;
        else if (is_target) down = true;
        else throw Fail("hash mismatch: your file matches neither the base "
                        "nor any target recorded in this .bytr — refusing to "
                        "patch mismatched things");
    }

    const Target* chosen = nullptr;
    if (!down) {
        if (memcmp(cur_sha, b.base.sha, 32) != 0)
            throw Fail("hash mismatch: your file is not the base this delta "
                       "was created from");
        if (!b.has_up) throw Fail("this .bytr carries no up (update) delta");
        if (!want_version.empty()) {
            for (auto& t : b.targets)
                if (t.desc.ver == want_version) { chosen = &t; break; }
            if (!chosen) throw Fail("no target with version \"" + want_version + "\"");
        } else {
            chosen = &b.targets.back();  // the last-listed target = newest
        }
        if (memcmp(cur_sha, chosen->desc.sha, 32) == 0) {
            rp.kept.push_back(what + " (already the target)");
            return;
        }
    } else {
        for (auto& t : b.targets)
            if (memcmp(cur_sha, t.desc.sha, 32) == 0) { chosen = &t; break; }
        if (!chosen) {
            if (memcmp(cur_sha, b.base.sha, 32) == 0) {
                rp.kept.push_back(what + " (already the base)");
                return;
            }
            throw Fail("hash mismatch: your file matches no target recorded "
                       "in this .bytr — refusing to patch mismatched things");
        }
        if (!b.has_down) throw Fail("this .bytr carries no down delta");
    }

    Loaded l = load_blob(b, data, *chosen, down);
    const u8* expect = down ? b.base.sha : chosen->desc.sha;
    {
        std::error_code ec;
        u64 fsz = u64(fs::file_size(fs::path(what), ec));
        if (!ec && fsz <= apply_stream_min()) {
            // small-file fast path: whole-buffer apply (RAM bounded, faster
            // for the many-small-files case); digest verified before replace
            std::vector<u8> cur = read_file(what);
            std::vector<u8> out = delta_apply(cur.data(), cur.size(), l.blob);
            u8 os2[32];
            {
                Sha256 s;
                s.update(out.data(), out.size());
                s.finish(os2);
            }
            if (memcmp(os2, expect, 32) != 0)
                throw Fail(std::string("post-patch hash mismatch — aborting, "
                                       "your file was not touched (expected ") +
                           hash_disp16(expect) + ", got " + hash_disp16(os2) + ")");
            write_file(tmp_name(what), out.data(), out.size());
            atomic_replace(tmp_name(what), what);
            rp.written.push_back(what);
            return;
        }
    }
    // streamed apply: base seeks, output streams to a temp with a running
    // hash; the temp is DELETED on any mismatch (nothing replaces the file
    // unless the digest matches the recorded target exactly)
    delta_apply_stream(what, tmp_name(what), l.blob, expect, true,
                       apply_chunk_size());
    atomic_replace(tmp_name(what), what);
    rp.written.push_back(what);
}

// ---- folder mode ----

void apply_folder(const Bytr& b, const std::vector<u8>& data, const std::string& what,
                  int force, const std::string& want_version, ResultPaths& rp) {
    std::vector<FileHash> local;
    u64 local_size = 0;
    std::vector<u8> lsha = folder_manifest_hash(what, &local, &local_size);
    std::map<std::string, std::vector<u8>> lmap;
    for (auto& f : local) lmap[f.rel] = std::vector<u8>(f.sha, f.sha + 32);

    bool down = force == 2;
    const Target* chosen = nullptr;
    if (force == 0) {
        bool base_match = memcmp(lsha.data(), b.base.sha, 32) == 0;
        const Target* tgt_match = nullptr;
        for (auto& t : b.targets)
            if (memcmp(lsha.data(), t.desc.sha, 32) == 0) { tgt_match = &t; break; }
        if (base_match) down = false;
        else if (tgt_match) down = true;
        // else: partial state -> per-file matching below (up assumed)
    }
    if (!down && !want_version.empty()) {
        for (auto& t : b.targets)
            if (t.desc.ver == want_version) { chosen = &t; break; }
        if (!chosen) throw Fail("no target with version \"" + want_version + "\"");
    } else if (!down) {
        chosen = &b.targets.back();
        if (memcmp(lsha.data(), chosen->desc.sha, 32) == 0) {
            rp.kept.push_back(what + " (already the target)");
            return;
        }
    } else {
        for (auto& t : b.targets)
            if (memcmp(lsha.data(), t.desc.sha, 32) == 0) { chosen = &t; break; }
        if (!chosen) throw Fail("hash mismatch: folder matches no target; "
                                "cannot downgrade a partial state");
    }

    bool exact_base = down ? true : memcmp(lsha.data(), b.base.sha, 32) == 0;

    Loaded l = load_blob(b, data, *chosen, down);
    const u8* p = l.blob.data();
    size_t n = l.blob.size(), o = 0;

    struct PendingDel { std::string path, abs; };
    (void)0;
    std::vector<PendingDel> dels;
    std::set<std::string> recognized;  // paths this delta knows

    if (o + 4 > n) throw Fail("bytr: folder payload truncated");
    o += 4;  // entry count (informational; walk to the end)
    while (o < n) {
        if (o + 1 > n) break;
        u8 op = p[o++];
        std::string rel;
        {
            if (o + 2 > n) throw Fail("bytr: folder payload truncated (path)");
            u16 len = r_u16(p + o);
            o += 2;
            if (o + len > n) throw Fail("bytr: folder payload truncated (path)");
            rel.assign(reinterpret_cast<const char*>(p + o), len);
            o += len;
        }
        auto need_sha = [&](u8 out[32]) {
            if (o + 32 > n) throw Fail("bytr: folder payload truncated (sha)");
            memcpy(out, p + o, 32);
            o += 32;
        };
        recognized.insert(rel);
        std::string abs = what + "/" + rel;
        std::vector<u8> local_sha;
        auto it = lmap.find(rel);
        if (it != lmap.end()) local_sha = it->second;

        if (op == OP_KEEP) {
            u8 to[32];
            need_sha(to);
            if (local_sha.empty()) {
                // keep of a file we do not have -> it exists in the to-state;
                // without content we cannot restore it unless ADD exists
                if (!exact_base)
                    throw Fail("missing file (recognized, no content): " + rel);
            } else if (memcmp(local_sha.data(), to, 32) != 0) {
                throw Fail("KEEP mismatch for " + rel + " — your copy differs");
            } else {
                rp.kept.push_back(rel);
            }
        } else if (op == OP_PATCH) {
            u8 to[32], from[32];
            need_sha(to);
            need_sha(from);
            if (o + 8 > n) throw Fail("bytr: truncated (ops len)");
            u64 ops_len = r_u64(p + o);
            o += 8;
            if (o + ops_len > n) throw Fail("bytr: truncated (ops)");
            if (local_sha.empty()) {
                throw Fail("patch target missing: " + rel +
                           " (base state file absent)");
            }
            if (memcmp(local_sha.data(), from, 32) != 0) {
                // unrecognized local content: skip (recognized-hashes-only law)
                rp.unknown.push_back(rel + " (patch skipped: different content)");
                o += size_t(ops_len);
                continue;
            }
            std::vector<u8> ops(p + o, p + o + size_t(ops_len));
            o += size_t(ops_len);
            std::error_code fec;
            u64 ffsz = u64(fs::file_size(fs::path(abs), fec));
            bool streamed = !fec && ffsz > apply_stream_min();
            try {
                if (streamed) {
                    delta_apply_stream(abs, tmp_name(abs), ops, to, true,
                                       apply_chunk_size());
                } else {
                    // small-file fast path (RAM bounded by the threshold law)
                    std::vector<u8> base_bytes = read_file(abs);
                    std::vector<u8> out2 = delta_apply(base_bytes.data(),
                                                       base_bytes.size(), ops);
                    Sha256 s2;
                    s2.update(out2.data(), out2.size());
                    u8 os2[32];
                    s2.finish(os2);
                    if (memcmp(os2, to, 32) != 0)
                        throw Fail("post-patch hash mismatch for " + rel +
                                   " — file not touched");
                    write_file(tmp_name(abs), out2.data(), out2.size());
                }
            } catch (Fail&) {
                throw Fail("post-patch hash mismatch for " + rel +
                           " — file not touched");
            }
            atomic_replace(tmp_name(abs), abs);
            rp.written.push_back(rel);
        } else if (op == OP_ADD) {
            u8 to[32];
            need_sha(to);
            if (o + 8 > n) throw Fail("bytr: truncated (content len)");
            u64 clen = r_u64(p + o);
            o += 8;
            if (o + clen > n) throw Fail("bytr: truncated (content)");
            if (!local_sha.empty() && memcmp(local_sha.data(), to, 32) == 0) {
                rp.kept.push_back(rel);
                o += size_t(clen);
                continue;
            }
            std::vector<u8> content(p + o, p + o + size_t(clen));
            o += size_t(clen);
            u8 cs[32];
            {
                Sha256 s;
                s.update(content.data(), content.size());
                s.finish(cs);
            }
            if (memcmp(cs, to, 32) != 0) throw Fail("ADD content hash mismatch: " + rel);
            fs::create_directories(fs::path(abs).parent_path());
            write_file(tmp_name(abs), content.data(), content.size());
            atomic_replace(tmp_name(abs), abs);
            rp.written.push_back(rel + " (added)");
        } else if (op == OP_DELETE) {
            u8 to[32];
            need_sha(to);  // single sha = the FROM-state hash to verify
            u8* from = to;
            if (local_sha.empty()) continue;  // already gone
            if (memcmp(local_sha.data(), from, 32) != 0) {
                rp.unknown.push_back(rel + " (delete skipped: different content)");
                continue;
            }
            dels.push_back({rel, abs});
        } else {
            throw Fail("unknown folder op tag");
        }
    }
    // deletes only after every patch/add succeeded
    for (auto& d : dels) {
        std::error_code ec;
        fs::remove(fs::path(d.abs), ec);
        if (!ec) rp.deleted.push_back(d.path);
    }
    // unknown extras (recognized-hashes-only law): report, never touch
    for (auto& kv : lmap)
        if (recognized.count(kv.first) == 0) rp.unknown.push_back(kv.first + " (extra)");
}

}  // namespace

ResultPaths apply(const Bytr& b, const std::string& bytr_path,
                  const std::string& what, int force,
                  const std::string& want_version) {
    ResultPaths rp;
    if (b.kind == 0) {
        if (!fs::is_regular_file(fs::path(what)))
            throw Fail("this .bytr patches a FILE, but the path is not a file: " + what);
        std::vector<u8> data = read_file(bytr_path);
        apply_file(b, data, what, force, want_version, rp);
    } else {
        if (!fs::is_directory(fs::path(what)))
            throw Fail("this .bytr patches a FOLDER, but the path is not a folder: " + what);
        std::vector<u8> data = read_file(bytr_path);
        apply_folder(b, data, what, force, want_version, rp);
    }
    return rp;
}

}  // namespace byt
