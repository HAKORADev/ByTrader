// ByTrader — sha256.hpp: dependency-free SHA-256 (FIPS 180-4).
#pragma once
#include "util.hpp"

namespace byt {

class Sha256 {
public:
    Sha256() { reset(); }
    void reset();
    void update(const u8* data, size_t len);
    // 32-byte digest into out
    void finish(u8 out[32]);

    static std::vector<u8> hash(const u8* d, size_t n) {
        Sha256 s;
        s.update(d, n);
        u8 o[32];
        s.finish(o);
        return std::vector<u8>(o, o + 32);
    }
    static std::vector<u8> hash(const std::vector<u8>& d) { return hash(d.data(), d.size()); }

private:
    u32 st[8];
    u64 bits;
    u8 buf[64];
    size_t buflen;
    void block(const u8* p);
};

// streaming file hash (1 MiB chunks)
std::vector<u8> hash_file(const std::string& path);

// session-45: hash many files across ALL CPU cores (chunk size from free
// RAM). out[i] gets the digest of paths[i]; missing files yield all-zero
// digests. Hashes are independent chains -> embarrassingly parallel.
void hash_files_parallel(const std::vector<std::string>& paths,
                         std::vector<std::array<u8, 32>>& out);

}  // namespace byt
