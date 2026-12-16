// ByTrader — delta.hpp: binary diff engine (rolling-hash copy/literal
// encoding — rsync/xdelta style) and its applier.
#pragma once
#include "util.hpp"

namespace byt {

// ops stream: u8 tag (0=LIT: u64 len + bytes; 1=COPY: u64 src, u64 len from
// the base buffer). Applying the ops to base reproduces target byte-for-byte.
std::vector<u8> delta_encode(const u8* base, size_t base_n,
                             const u8* target, size_t target_n);
std::vector<u8> delta_apply(const u8* base, size_t base_n,
                            const std::vector<u8>& ops);

inline std::vector<u8> delta_encode(const std::vector<u8>& base,
                                    const std::vector<u8>& target) {
    return delta_encode(base.data(), base.size(), target.data(), target.size());
}

// session-45 streaming applier: base stays ON DISK (seeks), ops live in RAM
// (they are the small part), the output streams to out_path with a running
// SHA-256; expected_out (may be all-zero) is verified BEFORE the caller
// replaces anything. RAM = ops + chunk buffers only. Returns the out digest.
// Throws on any mismatch WITHOUT leaving a valid-looking file behind.
std::array<u8, 32> delta_apply_stream(const std::string& base_path,
                                      const std::string& out_path,
                                      const std::vector<u8>& ops,
                                      const u8 expected_out[32],
                                      bool verify_expected,
                                      u64 chunk_size);

}  // namespace byt
