// ByTrader — gpu.hpp (session-45): CUDA hashing backend, driver-API only.
// Law: user machines need NO CUDA toolkit — the PTX (compiled once on a CUDA
// machine, embedded as a string) loads through the driver at runtime. NVIDIA
// devices get a dedicated path (batched multi-file SHA-256 — thousands of
// independent chains in one launch); every other machine falls back to the
// CPU pool transparently. All detected GPUs are used, device by device.
#pragma once
#include "util.hpp"
#include <array>
#include <string>
#include <vector>

namespace byt {

// true when a CUDA driver + at least one device answer right now
bool gpu_available();

// batched multi-file SHA-256 on the GPU(s). Returns false (and fills nothing)
// when no GPU can serve this workload — caller falls back to the CPU pool.
// Files larger than the per-batch VRAM budget are hashed on the CPU path by
// the caller; the GPU takes the many-small-files case where it dominates.
bool gpu_hash_files(const std::vector<std::string>& paths,
                    std::vector<std::array<u8, 32>>& out);

}  // namespace byt
