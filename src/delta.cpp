// ByTrader — delta.cpp: rolling-hash binary diff (copy/literal encoder).
//
// Strategy (rsync/xdelta family, deterministic):
//   - index the base: 24-byte rolling Rabin-Karp window hashed at every
//     STRIDE-th position (STRIDE adapts so the table stays ~O(base/8))
//   - walk the target: at each position look up the rolling hash, verify
//     candidates by memcmp, extend the best match forward (and backward
//     into pending literals), emit COPY; otherwise buffer a literal byte
//   - MIN_COPY: a match must be >= the window (24) to beat a literal
//   - identical files encode to a single COPY (near-zero payload)
#include "delta.hpp"
#include "sha256.hpp"
#include <array>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <unordered_map>

namespace byt {

namespace {

constexpr size_t WIN = 24;      // rolling window / minimum match
constexpr u64 HB = 0x100000001b3ULL;  // polynomial base (prime > 255)
// HB^(WIN-1) — the weight of the leading byte, used when sliding
static const u64 HB_W1 = [] {
    u64 v = 1;
    for (size_t k = 1; k < WIN; k++) v *= HB;
    return v;
}();

inline u64 seed_hash(const u8* p, size_t pos) {
    // h = sum p[pos+k] * HB^(WIN-1-k)  (mod 2^64)
    u64 h = 0;
    for (size_t k = 0; k < WIN; k++)
        h = h * HB + p[pos + k];
    return h;
}

// slide the window one byte forward: drop out_byte, add in_byte
inline u64 roll_hash(u64 h, u8 out_byte, u8 in_byte) {
    return (h - u64(out_byte) * HB_W1) * HB + u64(in_byte);
}

inline void put_u64(std::vector<u8>& v, u64 x) {
    for (int i = 0; i < 8; i++) v.push_back(u8(x >> (8 * i)));
}
inline u64 get_u64(const u8* p, size_t& o, size_t n) {
    if (o + 8 > n) throw Fail("delta ops truncated");
    u64 x = 0;
    for (int i = 7; i >= 0; i--) x = (x << 8) | p[o + i];
    o += 8;
    return x;
}

}  // namespace

std::vector<u8> delta_encode(const u8* base, size_t base_n,
                             const u8* target, size_t target_n) {
    std::vector<u8> ops;
    if (base_n == 0 && target_n == 0) return ops;

    // whole-file fast path
    if (base_n == target_n && (base_n == 0 || memcmp(base, target, base_n) == 0)) {
        ops.push_back(1);
        put_u64(ops, 0);
        put_u64(ops, base_n);
        return ops;
    }

    // sparse index of base windows
    size_t stride = 1;
    while (base_n / stride > (24u << 20) / 8)  // cap table ~3M entries
        stride *= 2;
    if (stride < 4 && base_n > (1u << 20)) stride = 4;
    std::unordered_map<u64, std::vector<u32>> table;
    table.reserve(base_n / stride + 1);
    if (base_n >= WIN) {
        u64 h = seed_hash(base, 0);
        for (size_t i = 0; i + WIN <= base_n; i++) {
            if (i % stride == 0)
                table[h].push_back(u32(i));
            if (i + WIN < base_n)
                h = roll_hash(h, base[i], base[i + WIN]);
        }
    }

    std::vector<u8> lit;
    size_t i = 0;
    u64 h = 0;
    bool have_h = false;
    const size_t MAX_EXT = 16u << 20;  // extend a match at most 16 MB per step
    while (i < target_n) {
        size_t best_ofs = 0, best_len = 0;
        if (base_n >= WIN && target_n - i >= 1) {
            // (re)compute the rolling hash lazily
            if (!have_h) {
                size_t take = target_n - i < WIN ? target_n - i : WIN;
                if (take == WIN) {
                    h = seed_hash(target, i);
                    have_h = true;
                }
            }
            if (have_h) {
                auto it = table.find(h);
                if (it != table.end()) {
                    for (u32 cand : it->second) {
                        // verify + extend forward
                        size_t k = 0;
                        while (cand + k < base_n && i + k < target_n &&
                               base[cand + k] == target[i + k] && k < MAX_EXT)
                            k++;
                        if (k > best_len) {
                            best_len = k;
                            best_ofs = cand;
                            if (best_len >= MAX_EXT) break;
                        }
                    }
                }
            }
        }
        if (best_len >= WIN) {
            // extend backward into pending literals (tighter patch)
            size_t back = 0;
            while (back < lit.size() && best_ofs > back &&
                   base[best_ofs - back - 1] == lit[lit.size() - back - 1])
                back++;
            if (back) {
                best_ofs -= back;
                best_len += back;
                lit.resize(lit.size() - back);
            }
            if (!lit.empty()) {
                ops.push_back(0);
                put_u64(ops, lit.size());
                ops.insert(ops.end(), lit.begin(), lit.end());
                lit.clear();
            }
            ops.push_back(1);
            put_u64(ops, best_ofs);
            put_u64(ops, best_len);
            i += best_len - back;  // the back bytes were already consumed
            have_h = false;  // re-seed at the new position
        } else {
            lit.push_back(target[i]);
            i++;
            // keep the rolling window current: drop target[i-1],
            // add target[i+WIN-1]
            if (have_h) {
                if (i + WIN <= target_n)
                    h = roll_hash(h, target[i - 1], target[i + WIN - 1]);
                else
                    have_h = false;
            }
        }
    }
    if (!lit.empty()) {
        ops.push_back(0);
        put_u64(ops, lit.size());
        ops.insert(ops.end(), lit.begin(), lit.end());
    }
    return ops;
}

std::vector<u8> delta_apply(const u8* base, size_t base_n,
                            const std::vector<u8>& ops) {
    std::vector<u8> out;
    const u8* p = ops.data();
    size_t n = ops.size(), o = 0;
    while (o < n) {
        u8 tag = p[o++];
        if (tag == 0) {
            u64 len = get_u64(p, o, n);
            if (o + len > n) throw Fail("delta ops truncated (literal)");
            out.insert(out.end(), p + o, p + o + len);
            o += size_t(len);
        } else if (tag == 1) {
            u64 src = get_u64(p, o, n);
            u64 len = get_u64(p, o, n);
            if (src > base_n || src + len > base_n)
                throw Fail("delta ops reference outside base");
            out.insert(out.end(), base + src, base + src + len);
        } else {
            throw Fail("unknown delta op tag");
        }
    }
    return out;
}

std::array<u8, 32> delta_apply_stream(const std::string& base_path,
                                      const std::string& out_path,
                                      const std::vector<u8>& ops,
                                      const u8 expected_out[32],
                                      bool verify_expected,
                                      u64 chunk_size) {
    std::ifstream base(base_path, std::ios::binary);
    if (!base) throw Fail("delta_apply_stream: cannot open base: " + base_path);
    base.seekg(0, std::ios::end);
    std::streamoff base_n = base.tellg();
    if (base_n < 0) throw Fail("delta_apply_stream: cannot size base");
    base.seekg(0, std::ios::beg);
    std::ofstream out(out_path, std::ios::binary | std::ios::trunc);
    if (!out) throw Fail("delta_apply_stream: cannot open out: " + out_path);
    if (chunk_size == 0) chunk_size = 4u << 20;
    std::vector<char> buf;
    buf.resize(size_t(chunk_size));
    Sha256 s;
    const u8* p = ops.data();
    size_t n = ops.size(), o = 0;
    while (o < n) {
        u8 tag = p[o++];
        if (tag == 0) {
            u64 len = get_u64(p, o, n);
            if (o + len > n) throw Fail("delta ops truncated (literal)");
            // literals stream from the ops buffer in chunk_size pieces
            u64 left = len, off = o;
            while (left) {
                u64 take = left < chunk_size ? left : chunk_size;
                out.write(reinterpret_cast<const char*>(p + off),
                          std::streamsize(take));
                s.update(p + off, size_t(take));
                off += take; left -= take;
            }
            o += size_t(len);
        } else if (tag == 1) {
            u64 src = get_u64(p, o, n);
            u64 len = get_u64(p, o, n);
            if (u64(base_n) < src || u64(base_n) < src + len)
                throw Fail("delta ops reference outside base");
            base.seekg(std::streamoff(src), std::ios::beg);
            u64 left = len;
            while (left) {
                u64 take = left < chunk_size ? left : chunk_size;
                base.read(buf.data(), std::streamsize(take));
                if (size_t(base.gcount()) != size_t(take))
                    throw Fail("delta_apply_stream: short base read");
                out.write(buf.data(), std::streamsize(take));
                s.update(reinterpret_cast<const u8*>(buf.data()), size_t(take));
                left -= take;
            }
        } else {
            throw Fail("unknown delta op tag");
        }
    }
    out.flush();
    if (!out) throw Fail("delta_apply_stream: write failed (disk full?)");
    u8 d[32];
    s.finish(d);
    std::array<u8, 32> r;
    memcpy(r.data(), d, 32);
    if (verify_expected && memcmp(d, expected_out, 32) != 0) {
        std::remove(out_path.c_str());
        throw Fail(std::string("post-patch hash mismatch — output deleted "
                               "(expected ") + hash_disp(expected_out) +
                   ", got " + hash_disp(d) + ")");
    }
    return r;
}

}  // namespace byt
