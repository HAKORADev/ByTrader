// sha256_many.cu — batched multi-file SHA-256, one thread per file.
// ABI must match gpu.cpp hash_batch(): args = {data*, ofs*, len*, dig*, n}.
// Each thread hashes data[ofs[i] .. ofs[i]+len[i]) and writes 32 big-endian
// digest bytes at dig + i*32. Empty files (len=0) leave zeros — same
// "no state" semantics as the CPU fallback.
typedef unsigned int u32;
typedef unsigned long long u64;

__device__ __constant__ u32 K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u,
    0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u, 0xe49b69c1u, 0xefbe4786u,
    0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
    0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u, 0xa2bfe8a1u, 0xa81a664bu,
    0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au,
    0x5b9cca4fu, 0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u};

__device__ inline u32 rotr32(u32 x, int n) { return (x >> n) | (x << (32 - n)); }

// compress one 64-byte block into st[8] (big-endian words already in host order)
__device__ inline void sha_block(u32 st[8], const unsigned char* p) {
    u32 w[64];
#pragma unroll
    for (int i = 0; i < 16; i++)
        w[i] = (u32(p[i * 4]) << 24) | (u32(p[i * 4 + 1]) << 16) |
               (u32(p[i * 4 + 2]) << 8) | u32(p[i * 4 + 3]);
#pragma unroll
    for (int i = 16; i < 64; i++) {
        u32 s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        u32 s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    u32 a = st[0], b = st[1], c = st[2], d = st[3];
    u32 e = st[4], f = st[5], g = st[6], h = st[7];
#pragma unroll
    for (int i = 0; i < 64; i++) {
        u32 S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        u32 ch = (e & f) ^ (~e & g);
        u32 t1 = h + S1 + ch + K[i] + w[i];
        u32 S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        u32 mj = (a & b) ^ (a & c) ^ (b & c);
        u32 t2 = S0 + mj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    st[0] += a; st[1] += b; st[2] += c; st[3] += d;
    st[4] += e; st[5] += f; st[6] += g; st[7] += h;
}

extern "C" __global__ void sha256_many(const unsigned char* data,
                                       const u64* ofs, const u64* len,
                                       unsigned char* dig, int n_files) {
    int i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i >= n_files) return;
    u64 n = len[i];
    if (n == 0) return;  // zero digest = "no state" (caller contract)
    const unsigned char* p = data + ofs[i];

    u32 st[8] = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
                 0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};

    u64 full = n / 64;
    for (u64 k = 0; k < full; k++) sha_block(st, p + k * 64);

    // tail: up to 2 blocks (padding + length)
    unsigned char last[128];
    u64 r = n - full * 64;
    int lt = 0;
    for (u64 k = 0; k < r; k++) last[lt++] = p[full * 64 + k];
    last[lt++] = 0x80;
    int blocks = (lt <= 56) ? 1 : 2;
    for (int k = lt; k < blocks * 64; k++) last[k] = 0;
    u64 bits = n * 8ULL;
    for (int k = 0; k < 8; k++)
        last[blocks * 64 - 8 + k] = (unsigned char)((bits >> (56 - 8 * k)) & 0xFF);
    sha_block(st, last);
    if (blocks == 2) sha_block(st, last + 64);

    unsigned char* out = dig + size_t(i) * 32;
#pragma unroll
    for (int k = 0; k < 8; k++) {
        out[k * 4]     = (unsigned char)(st[k] >> 24);
        out[k * 4 + 1] = (unsigned char)(st[k] >> 16);
        out[k * 4 + 2] = (unsigned char)(st[k] >> 8);
        out[k * 4 + 3] = (unsigned char)(st[k]);
    }
}
