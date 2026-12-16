// sha256_many.cu — ByTrader CUDA hashing kernel (session-45).
// One thread = one independent SHA-256 chain over one input buffer.
// GPU wins exactly where the CPU cannot: THOUSANDS of independent files
// (folder-manifest hashing) in one launch. Single big files stay on the CPU
// (a single SHA-256 chain is serial by construction).
// Built to PTX on a CUDA machine (Kaggle T4) and loaded at RUNTIME through
// the driver API — user machines need only the NVIDIA driver, no toolkit.
#include <cuda_runtime.h>

__device__ __constant__ unsigned K[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};

__device__ unsigned rotr(unsigned x, unsigned n) { return (x >> n) | (x << (32 - n)); }

__device__ void sha256_block(unsigned* st, const unsigned char* p) {
    unsigned w[64];
    for (int i = 0; i < 16; i++)
        w[i] = (unsigned(p[4*i]) << 24) | (unsigned(p[4*i+1]) << 16) |
               (unsigned(p[4*i+2]) << 8) | unsigned(p[4*i+3]);
    for (int i = 16; i < 64; i++) {
        unsigned s0 = rotr(w[i-15],7) ^ rotr(w[i-15],18) ^ (w[i-15] >> 3);
        unsigned s1 = rotr(w[i-2],17) ^ rotr(w[i-2],19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    unsigned a=st[0],b=st[1],c=st[2],d=st[3],e=st[4],f=st[5],g=st[6],h=st[7];
    for (int i = 0; i < 64; i++) {
        unsigned S1 = rotr(e,6) ^ rotr(e,11) ^ rotr(e,25);
        unsigned ch = (e & f) ^ ((~e) & g);
        unsigned t1 = h + S1 + ch + K[i] + w[i];
        unsigned S0 = rotr(a,2) ^ rotr(a,13) ^ rotr(a,22);
        unsigned mj = (a & b) ^ (a & c) ^ (b & c);
        unsigned t2 = S0 + mj;
        h=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }
    st[0]+=a; st[1]+=b; st[2]+=c; st[3]+=d; st[4]+=e; st[5]+=f; st[6]+=g; st[7]+=h;
}

extern "C" __global__ void sha256_many(
    const unsigned char* data,     // concatenated input buffers
    const unsigned long long* ofs, // n offsets into data
    const unsigned long long* len, // n lengths
    unsigned char* digests,        // n * 32 output
    int n)
{
    int i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i >= n) return;
    unsigned st[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
                      0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    unsigned long long off = ofs[i];
    unsigned long long bits = (unsigned long long)len[i] * 8;
    const unsigned char* q = data + off;
    unsigned long long full = len[i] / 64;
    for (unsigned long long k = 0; k < full; k++) sha256_block(st, q + k*64);
    // FIPS 180-4 padding: copy the tail, append 0x80, zero to length field,
    // big-endian bit count — one block when it fits, two when it does not
    unsigned char last[128];
    unsigned long long r = len[i] % 64;
    int lt = 0;
    for (unsigned long long k = 0; k < r; k++) last[lt++] = q[full*64 + k];
    last[lt++] = 0x80;
    int blocks = (lt <= 56) ? 1 : 2;
    while (lt < blocks * 64) last[lt++] = 0;
    for (int k = 0; k < 8; k++)
        last[blocks*64 - 8 + k] = (unsigned char)((bits >> (56 - 8*k)) & 0xFF);
    sha256_block(st, last);
    if (blocks == 2) sha256_block(st, last + 64);
    for (int k = 0; k < 8; k++) {
        digests[i*32 + 4*k]   = (st[k] >> 24) & 0xFF;
        digests[i*32 + 4*k+1] = (st[k] >> 16) & 0xFF;
        digests[i*32 + 4*k+2] = (st[k] >> 8) & 0xFF;
        digests[i*32 + 4*k+3] = st[k] & 0xFF;
    }
}
