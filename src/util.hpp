// ByTrader — util.hpp: small shared helpers (no external dependencies).
#pragma once
#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>
#include <fstream>
#include <stdexcept>

namespace byt {

using u8 = uint8_t;
using u16 = uint16_t;
using u32 = uint32_t;
using u64 = uint64_t;

struct Fail : std::runtime_error {
    explicit Fail(const std::string& m) : std::runtime_error(m) {}
};

inline void w_u16(std::vector<u8>& v, u16 x) {
    v.push_back(u8(x)); v.push_back(u8(x >> 8));
}
inline void w_u32(std::vector<u8>& v, u32 x) {
    for (int i = 0; i < 4; i++) v.push_back(u8(x >> (8 * i)));
}
inline void w_u64(std::vector<u8>& v, u64 x) {
    for (int i = 0; i < 8; i++) v.push_back(u8(x >> (8 * i)));
}
inline u16 r_u16(const u8* p) { return u16(p[0]) | u16(p[1]) << 8; }
inline u32 r_u32(const u8* p) {
    return u32(p[0]) | u32(p[1]) << 8 | u32(p[2]) << 16 | u32(p[3]) << 24;
}
inline u64 r_u64(const u8* p) {
    u64 x = 0;
    for (int i = 7; i >= 0; i--) x = (x << 8) | p[i];
    return x;
}

inline std::vector<u8> read_file(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) throw Fail("cannot open for reading: " + path);
    f.seekg(0, std::ios::end);
    std::streamoff n = f.tellg();
    if (n < 0) throw Fail("cannot size file: " + path);
    f.seekg(0, std::ios::beg);
    std::vector<u8> d(static_cast<size_t>(n));
    if (n > 0 && !f.read(reinterpret_cast<char*>(d.data()), n))
        throw Fail("short read: " + path);
    return d;
}

inline void write_file(const std::string& path, const u8* d, size_t n) {
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    if (!f) throw Fail("cannot open for writing: " + path);
    if (n > 0 && !f.write(reinterpret_cast<const char*>(d), std::streamsize(n)))
        throw Fail("short write: " + path);
    if (!f) throw Fail("write failed (disk full?): " + path);
}
inline void write_file(const std::string& path, const std::vector<u8>& d) {
    write_file(path, d.data(), d.size());
}

// human size: 1234567 -> "1.2 MB"
inline std::string hsize(u64 n) {
    char buf[64];
    if (n < 1024) { std::snprintf(buf, sizeof buf, "%llu B", (unsigned long long)n); return buf; }
    double v = double(n);
    const char* u[] = {"KB", "MB", "GB", "TB"};
    int i = -1;
    while (v >= 1024.0 && i < 3) { v /= 1024.0; i++; }
    std::snprintf(buf, sizeof buf, "%.1f %s", v, u[i]);
    return buf;
}

// sha256 hex, first 16 chars (display form)
inline std::string hash_disp(const u8* sha);

}  // namespace byt
