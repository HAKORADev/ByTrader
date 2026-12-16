// ByTrader — sha256.cpp: dependency-free SHA-256 (FIPS 180-4).
#include "sha256.hpp"
#include <cstring>

namespace byt {

namespace {
constexpr u32 K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
inline u32 rotr(u32 x, int n) { return (x >> n) | (x << (32 - n)); }
}  // namespace

void Sha256::reset() {
    st[0] = 0x6a09e667; st[1] = 0xbb67ae85; st[2] = 0x3c6ef372; st[3] = 0xa54ff53a;
    st[4] = 0x510e527f; st[5] = 0x9b05688c; st[6] = 0x1f83d9ab; st[7] = 0x5be0cd19;
    bits = 0;
    buflen = 0;
}

void Sha256::block(const u8* p) {
    u32 w[64];
    for (int i = 0; i < 16; i++)
        w[i] = u32(p[i * 4]) << 24 | u32(p[i * 4 + 1]) << 16 |
               u32(p[i * 4 + 2]) << 8 | u32(p[i * 4 + 3]);
    for (int i = 16; i < 64; i++) {
        u32 s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
        u32 s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    u32 a = st[0], b = st[1], c = st[2], d = st[3];
    u32 e = st[4], f = st[5], g = st[6], h = st[7];
    for (int i = 0; i < 64; i++) {
        u32 S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        u32 ch = (e & f) ^ (~e & g);
        u32 t1 = h + S1 + ch + K[i] + w[i];
        u32 S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        u32 mj = (a & b) ^ (a & c) ^ (b & c);
        u32 t2 = S0 + mj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    st[0] += a; st[1] += b; st[2] += c; st[3] += d;
    st[4] += e; st[5] += f; st[6] += g; st[7] += h;
}

void Sha256::update(const u8* data, size_t len) {
    bits += u64(len) * 8;
    while (len > 0) {
        size_t take = 64 - buflen;
        if (take > len) take = len;
        std::memcpy(buf + buflen, data, take);
        buflen += take;
        data += take;
        len -= take;
        if (buflen == 64) {
            block(buf);
            buflen = 0;
        }
    }
}

void Sha256::finish(u8 out[32]) {
    u64 total_bits = bits;
    u8 pad = 0x80;
    update(&pad, 1);
    u8 zero = 0;
    while (buflen != 56) update(&zero, 1);
    u8 lenb[8];
    for (int i = 0; i < 8; i++) lenb[i] = u8(total_bits >> (56 - 8 * i));
    // update() would re-add these bits; write directly
    std::memcpy(buf + buflen, lenb, 8);
    buflen += 8;
    block(buf);
    for (int i = 0; i < 8; i++) {
        out[i * 4] = u8(st[i] >> 24);
        out[i * 4 + 1] = u8(st[i] >> 16);
        out[i * 4 + 2] = u8(st[i] >> 8);
        out[i * 4 + 3] = u8(st[i]);
    }
}

std::vector<u8> hash_file(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) throw Fail("cannot open for hashing: " + path);
    Sha256 s;
    std::vector<char> chunk(1 << 20);
    while (f) {
        f.read(chunk.data(), std::streamsize(chunk.size()));
        std::streamsize got = f.gcount();
        if (got > 0) s.update(reinterpret_cast<const u8*>(chunk.data()), size_t(got));
    }
    u8 o[32];
    s.finish(o);
    return std::vector<u8>(o, o + 32);
}

std::string hash_disp(const u8* sha) {
    static const char* hex = "0123456789abcdef";
    std::string r;
    for (int i = 0; i < 8; i++) {
        r += hex[sha[i] >> 4];
        r += hex[sha[i] & 15];
    }
    return r;
}

}  // namespace byt


// ---- session-45: multi-core hashing --------------------------------------
#include "parallel.hpp"
#ifdef BYTR_HAS_GPU
#include "gpu.hpp"
#endif
#include <array>
#include <cstring>

namespace byt {

void hash_files_parallel(const std::vector<std::string>& paths,
                         std::vector<std::array<u8, 32>>& out) {
    out.assign(paths.size(), std::array<u8, 32>{});
    // session-45: GPU first (NVIDIA driver-only path), CPU pool as the
    // fallback — same digests either way, the SHA decides nothing here
#ifdef BYTR_HAS_GPU
    {
        std::vector<std::array<u8, 32>> tmp;
        if (gpu_hash_files(paths, tmp)) { out = tmp; return; }
        gpu_clear_run();  // CPU run: no GPU line may print for this op
    }
#endif
    Pool pool(pool_threads());
    pool.run(unsigned(paths.size()), [&](unsigned i) {
        try {
            std::vector<u8> h = hash_file(paths[i]);
            if (h.size() == 32) memcpy(out[i].data(), h.data(), 32);
        } catch (...) {
            // unreadable/missing: leave the all-zero digest (caller treats
            // it as "no state", exactly like the old per-file try/catch)
        }
    });
}

}  // namespace byt
