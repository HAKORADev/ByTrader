// ByTrader — bytr.cpp: .bytr creation, parsing, info, applying.
#include "bytr.hpp"
#include "sha256.hpp"
#include "delta.hpp"
#include "lzma2.hpp"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <array>
#include <map>
#include <set>

namespace byt {
namespace fs = std::filesystem;

// ---------------------------------------------------------------- helpers

static void w_str(std::vector<u8>& v, const std::string& s) {
    w_u16(v, u16(s.size()));
    v.insert(v.end(), s.begin(), s.end());
}
static void w_desc(std::vector<u8>& v, const Desc& d) {
    w_str(v, d.ver);
    w_str(v, d.name);
    w_u64(v, d.size);
    v.insert(v.end(), d.sha, d.sha + 32);
}
std::string r_str(const u8* p, size_t& o, size_t n) {
    if (o + 2 > n) throw Fail("bytr: header truncated");
    u16 len = r_u16(p + o);
    o += 2;
    if (o + len > n) throw Fail("bytr: header truncated (string)");
    std::string s(reinterpret_cast<const char*>(p + o), len);
    o += len;
    return s;
}
void r_desc(const u8* p, size_t& o, size_t n, Desc& d) {
    d.ver = r_str(p, o, n);
    d.name = r_str(p, o, n);
    if (o + 40 > n) throw Fail("bytr: header truncated (desc)");
    d.size = r_u64(p + o);
    o += 8;
    memcpy(d.sha, p + o, 32);
    o += 32;
}

std::string hash_disp16(const u8* s) {
    static const char* h = "0123456789abcdef";
    std::string r;
    for (int i = 0; i < 8; i++) { r += h[s[i] >> 4]; r += h[s[i] & 15]; }
    return r;
}

static std::string basename_of(const std::string& p) {
    std::string s = p;
    while (!s.empty() && (s.back() == '/' || s.back() == '\\')) s.pop_back();
    size_t a = s.find_last_of("/\\");
    return a == std::string::npos ? s : s.substr(a + 1);
}

std::string default_result_path(const std::string& base_path) {
    std::string stem = basename_of(base_path);
    size_t dot = stem.find_last_of('.');
    if (dot != std::string::npos && dot > 0) stem = stem.substr(0, dot);
    std::string clean;
    for (char c : stem) {
        if (isalnum((unsigned char)c) || c == '-' || c == '_') clean += c;
        if (clean.size() == 10) break;
    }
    if (clean.empty()) clean = "bytrader";
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    fs::path dir = fs::path(base_path).parent_path();
    char buf[32];
    snprintf(buf, sizeof buf, "%llu", (unsigned long long)ms);
    return (dir / (clean + "_" + buf + ".bytr")).string();
}

std::string resolve_result_path(const std::string& base_path,
                                const std::string& arg) {
    if (arg.empty()) return default_result_path(base_path);
    if (arg.back() == '/' || arg.back() == '\\') {
        std::error_code ec;
        fs::create_directories(fs::path(arg), ec);
        if (!fs::is_directory(fs::path(arg)))
            throw Fail("result folder cannot be created: " + arg);
        return (fs::path(arg) /
                fs::path(default_result_path(base_path)).filename()).string();
    }
    std::string p = arg;
    if (p.size() < 5 || p.substr(p.size() - 5) != ".bytr") p += ".bytr";
    return p;
}

// payload blob: [props][stream] when compressed; 0xFF props = stored raw
static void append_blob(std::vector<u8>& file, const std::vector<u8>& raw,
                        bool compress, u64& ofs, u64& len, u64& raw_len) {
    ofs = u64(file.size());
    raw_len = u64(raw.size());
    len = 0;
    if (raw.empty()) return;  // no blob at all
    if (compress) {
        u8 props = 0;
        std::vector<u8> comp = lz2_compress(raw.data(), raw.size(), props);
        if (comp.size() + 1 < raw.size()) {
            file.push_back(props);  // [props][lzma2 stream]
            file.insert(file.end(), comp.begin(), comp.end());
            len = u64(file.size()) - ofs;
            return;
        }
        file.push_back(0xFF);  // compression did not pay: stored raw
        file.insert(file.end(), raw.begin(), raw.end());
        len = u64(file.size()) - ofs;
        return;
    }
    file.insert(file.end(), raw.begin(), raw.end());
    len = u64(file.size()) - ofs;
}

std::vector<u8> blob_decode(const Bytr& b, const u8* p, u64 len) {
    if (len == 0) return {};
    if (!b.compressed) return std::vector<u8>(p, p + len);
    if (len < 1) throw Fail("bytr: empty blob");
    if (p[0] == 0xFF) return std::vector<u8>(p + 1, p + len);
    return lz2_decompress(p + 1, size_t(len - 1), p[0], 0);
}

// ------------------------------------------------------------ folder walks

// session-45: parallel manifest hashing (all cores, chunk size from free
// RAM). The walk stays serial (cheap stat calls); the SHA-256 work — the
// expensive part — spreads across every core.
std::vector<u8> folder_manifest_hash(const std::string& dir,
                                     std::vector<FileHash>* out_files,
                                     u64* out_size) {
    std::vector<fs::path> walk;
    u64 total = 0;
    std::error_code wec;
    fs::recursive_directory_iterator it(
        fs::path(dir), fs::directory_options::skip_permission_denied, wec), end;
    if (!wec) {
        while (it != end) {
            std::error_code ec;
            if (it->is_regular_file(ec)) {
                walk.push_back(it->path());
                total += u64(it->file_size(ec));
            }
            it.increment(wec);
            if (wec) break;
        }
    }
    std::vector<std::string> paths;
    std::vector<std::string> rels;
    for (auto& wp : walk) {
        paths.push_back(wp.string());
        rels.push_back(fs::relative(wp, dir).generic_string());
    }
    std::vector<std::array<u8, 32>> digests;
    hash_files_parallel(paths, digests);
    std::vector<FileHash> files;
    files.reserve(rels.size());
    for (size_t i = 0; i < rels.size(); i++) {
        FileHash fh;
        fh.rel = rels[i];
        memcpy(fh.sha, digests[i].data(), 32);
        files.push_back(std::move(fh));
    }
    std::sort(files.begin(), files.end(),
              [](const FileHash& a, const FileHash& b) { return a.rel < b.rel; });
    Sha256 s;
    for (auto& f : files) {
        std::string l = f.rel + "\x1f" + hash_disp16(f.sha) + "\n";
        s.update(reinterpret_cast<const u8*>(l.data()), l.size());
    }
    u8 d[32];
    s.finish(d);
    if (out_files) *out_files = files;
    if (out_size) *out_size = total;
    return std::vector<u8>(d, d + 32);
}

// ---------------------------------------------------------------- creators

std::vector<u8> create_file(const std::string& base_path,
                            const std::string& base_ver,
                            const std::vector<std::pair<std::string, std::string>>& targets,
                            Dir dir, bool compress) {
    std::vector<u8> base = read_file(base_path);
    Desc bd;
    bd.ver = base_ver;
    bd.name = basename_of(base_path);
    bd.size = u64(base.size());
    {
        Sha256 s;
        s.update(base.data(), base.size());
        s.finish(bd.sha);
    }

    struct PTarget {
        Desc d;
        std::vector<u8> up, dn;  // serialized payloads
    };
    std::vector<PTarget> ps;
    std::vector<std::array<u64, 6>> offs;
    std::vector<u8> payload;
    for (auto& tv : targets) {
        std::vector<u8> tb = read_file(tv.first);
        PTarget p;
        p.d.ver = tv.second;
        p.d.name = basename_of(tv.first);
        p.d.size = u64(tb.size());
        Sha256 s;
        s.update(tb.data(), tb.size());
        s.finish(p.d.sha);
        std::vector<u8> up, dn;
        if (dir != Dir::Down) up = delta_encode(base, tb);
        if (dir != Dir::Up) dn = delta_encode(tb, base);
        std::array<u64, 6> o{};
        append_blob(payload, up, compress, o[0], o[1], o[2]);
        append_blob(payload, dn, compress, o[3], o[4], o[5]);
        offs.push_back(o);
        ps.push_back(std::move(p));
        std::vector<u8>().swap(tb);
    }
    std::vector<u8>().swap(base);

    std::vector<u8> out;
    // v2 (session-45): the base path's containing folder rides along as a
    // resolution hint. v1 readers reject nothing — version byte bumped so
    // v1 binaries fail LOUDLY instead of misparsing.
    out.insert(out.end(), {'B', 'Y', 'T', 'R', 2, 0, 0, 0});
    w_u32(out, u32(ps.size()));
    w_str(out, fs::path(base_path).parent_path().string());
    u8 flags = 0;
    if (compress) flags |= 1;
    if (dir != Dir::Down) flags |= 2;
    if (dir != Dir::Up) flags |= 4;
    out[6] = flags;
    w_desc(out, bd);
    std::vector<size_t> tail_ofs;
    for (auto& p : ps) {
        w_desc(out, p.d);
        out.push_back(p.up.size() ? 1 : 0);
        out.push_back(p.dn.size() ? 1 : 0);
        tail_ofs.push_back(out.size());
        for (int i = 0; i < 6; i++) w_u64(out, 0);
        w_u32(out, 1);
    }
    // patch numeric fields (absolute payload offsets — only the two ofs
    // fields get the payload_start base; lengths stay raw)
    size_t payload_start = out.size();
    for (size_t i = 0; i < ps.size(); i++)
        for (int k = 0; k < 6; k++) {
            u64 v = offs[i][size_t(k)];
            if (k == 0 || k == 3) v += payload_start;
            for (int b = 0; b < 8; b++)
                out[tail_ofs[i] + size_t(k) * 8 + b] = u8(v >> (8 * b));
        }
    out.insert(out.end(), payload.begin(), payload.end());
    return out;
}


static void put_op(std::vector<u8>& r, u8 op, const std::string& rel,
                   const u8* to_sha, const u8* from_sha,
                   const std::vector<u8>* ops, const std::vector<u8>* content) {
    r.push_back(op);
    w_str(r, rel);
    r.insert(r.end(), to_sha, to_sha + 32);
    if (op == OP_PATCH) {
        r.insert(r.end(), from_sha, from_sha + 32);
        w_u64(r, u64(ops->size()));
        r.insert(r.end(), ops->begin(), ops->end());
    } else if (op == OP_ADD) {
        w_u64(r, u64(content->size()));
        r.insert(r.end(), content->begin(), content->end());
    } else if (op == OP_DELETE) {
        // the caller passes the FROM-state sha in the to_sha slot and the
        // entry carries exactly one sha (the applier mirrors this)
    }
}

std::vector<u8> create_folder(const std::string& base_path,
                              const std::string& base_ver,
                              const std::vector<std::pair<std::string, std::string>>& targets,
                              Dir dir, bool compress) {
    std::vector<FileHash> base_files;
    u64 base_total = 0;
    std::vector<u8> bsha = folder_manifest_hash(base_path, &base_files, &base_total);
    std::map<std::string, std::vector<u8>> bmap;
    for (auto& f : base_files) {
        std::vector<u8> v(f.sha, f.sha + 32);
        bmap[f.rel] = v;
    }

    Desc bd;
    bd.ver = base_ver;
    bd.name = basename_of(base_path);
    bd.size = base_total;
    memcpy(bd.sha, bsha.data(), 32);

    struct PTarget {
        Desc d;
        std::vector<u8> up, dn;
        size_t entries = 0;
    };
    std::vector<PTarget> ps;
    std::vector<std::array<u64, 6>> offs;
    std::vector<u8> payload;

    for (auto& tv : targets) {
        size_t entry_count = 0;
        std::vector<FileHash> tfiles;
        u64 ttotal = 0;
        std::vector<u8> tsha = folder_manifest_hash(tv.first, &tfiles, &ttotal);
        std::map<std::string, std::vector<u8>> tmap;
        for (auto& f : tfiles) {
            std::vector<u8> v(f.sha, f.sha + 32);
            tmap[f.rel] = v;
        }

        PTarget p;
        p.d.ver = tv.second;
        p.d.name = basename_of(tv.first);
        p.d.size = ttotal;
        memcpy(p.d.sha, tsha.data(), 32);

        std::set<std::string> all;
        for (auto& f : base_files) all.insert(f.rel);
        for (auto& f : tfiles) all.insert(f.rel);
        entry_count = all.size();

        std::vector<u8> up_raw, dn_raw;
        if (dir != Dir::Down) w_u32(up_raw, 0);  // replaced below
        if (dir != Dir::Up) w_u32(dn_raw, 0);
        // build both payloads entry by entry
        if (dir != Dir::Down) up_raw.clear();
        if (dir != Dir::Up) dn_raw.clear();
        if (dir != Dir::Down) w_u32(up_raw, 0);
        if (dir != Dir::Up) w_u32(dn_raw, 0);
        for (auto& rel : all) {
            bool ib = bmap.count(rel) != 0;
            bool it = tmap.count(rel) != 0;
            if (ib && it) {
                const std::vector<u8>& bs = bmap[rel];
                const std::vector<u8>& ts = tmap[rel];
                if (bs == ts) {
                    if (dir != Dir::Down)
                        put_op(up_raw, OP_KEEP, rel, ts.data(), nullptr, nullptr, nullptr);
                    if (dir != Dir::Up)
                        put_op(dn_raw, OP_KEEP, rel, bs.data(), nullptr, nullptr, nullptr);
                } else {
                    std::vector<u8> bb = read_file(base_path + "/" + rel);
                    std::vector<u8> tb = read_file(tv.first + "/" + rel);
                    std::vector<u8> fops = delta_encode(bb, tb);
                    std::vector<u8> rops = delta_encode(tb, bb);
                    if (dir != Dir::Down)
                        put_op(up_raw, OP_PATCH, rel, ts.data(), bs.data(), &fops, nullptr);
                    if (dir != Dir::Up)
                        put_op(dn_raw, OP_PATCH, rel, bs.data(), ts.data(), &rops, nullptr);
                }
            } else if (it) {  // ADD (up) / DELETE (down)
                std::vector<u8> tb = read_file(tv.first + "/" + rel);
                const std::vector<u8>& ts = tmap[rel];
                if (dir != Dir::Down)
                    put_op(up_raw, OP_ADD, rel, ts.data(), nullptr, nullptr, &tb);
                if (dir != Dir::Up)
                    put_op(dn_raw, OP_DELETE, rel, ts.data(), nullptr, nullptr, nullptr);
            } else {  // DELETE (up) / ADD (down)
                std::vector<u8> bb = read_file(base_path + "/" + rel);
                const std::vector<u8>& bs = bmap[rel];
                if (dir != Dir::Down)
                    put_op(up_raw, OP_DELETE, rel, bs.data(), nullptr, nullptr, nullptr);
                if (dir != Dir::Up)
                    put_op(dn_raw, OP_ADD, rel, bs.data(), nullptr, nullptr, &bb);
            }
        }
        // entry counts at payload start
        // (count of entries = number of ops written; recount by scan is
        //  unnecessary — the applier walks ops until the payload ends, and
        //  entry_count in the descriptor is informational)

        std::array<u64, 6> o{};
        append_blob(payload, up_raw, compress, o[0], o[1], o[2]);
        append_blob(payload, dn_raw, compress, o[3], o[4], o[5]);
        offs.push_back(o);
        p.entries = entry_count;
        ps.push_back(std::move(p));
    }

    std::vector<u8> out;
    out.insert(out.end(), {'B', 'Y', 'T', 'R', 2, 1, 0, 0});
    w_u32(out, u32(ps.size()));
    w_str(out, fs::path(base_path).string());  // v2 root hint: the folder itself
    u8 flags = 0;
    if (compress) flags |= 1;
    if (dir != Dir::Down) flags |= 2;
    if (dir != Dir::Up) flags |= 4;
    out[6] = flags;
    w_desc(out, bd);
    std::vector<size_t> tail_ofs;
    for (size_t i = 0; i < ps.size(); i++) {
        w_desc(out, ps[i].d);
        out.push_back(offs[i][1] > 0 ? 1 : 0);  // has_up (up_len > 0)
        out.push_back(offs[i][4] > 0 ? 1 : 0);  // has_down
        tail_ofs.push_back(out.size());
        for (int k = 0; k < 6; k++) w_u64(out, 0);
        w_u32(out, u32(ps[i].entries));
    }
    size_t payload_start = out.size();
    for (size_t i = 0; i < ps.size(); i++)
        for (int k = 0; k < 6; k++) {
            u64 v = offs[i][size_t(k)];
            if (k == 0 || k == 3) v += payload_start;  // only ofs fields
            for (int b = 0; b < 8; b++)
                out[tail_ofs[i] + size_t(k) * 8 + b] = u8(v >> (8 * b));
        }
    out.insert(out.end(), payload.begin(), payload.end());
    return out;
}

}  // namespace byt
