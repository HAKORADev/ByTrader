// ByTrader — lzma2.hpp: LZMA2 (de)compression over the vendored public-domain
// LZMA SDK (no external tools, no system archivers).
#pragma once
#include "util.hpp"

namespace byt {

// LZMA2 preset 9 (64 MB dictionary), single-threaded.
std::vector<u8> lz2_compress(const u8* data, size_t n, u8& props_out);
inline std::vector<u8> lz2_compress(const std::vector<u8>& d, u8& props_out) {
    return lz2_compress(d.data(), d.size(), props_out);
}

// data = raw LZMA2 stream (props byte NOT included)
std::vector<u8> lz2_decompress(const u8* data, size_t n, u8 props, size_t expected);

}  // namespace byt
