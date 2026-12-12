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

}  // namespace byt
