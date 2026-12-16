// ByTrader — gpu.hpp (session-45/47): CUDA hashing backend, driver-API only.
// Law: user machines need NO CUDA toolkit — the PTX (compiled once, embedded
// as a string) loads through the installed driver at runtime. NVIDIA devices
// get a dedicated path (batched multi-file SHA-256 — thousands of independent
// chains in one launch); every other machine falls back to the CPU pool
// transparently. All detected GPUs are used, device by device.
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

// session-47: what the last run did on the GPU (probes + one batch = one
// entry). used=false on machines without a driver — callers print nothing.
struct GpuRun {
    bool used = false;
    std::string device;   // device name as the driver reports it
    unsigned files = 0;   // files this run hashed on the GPU
    u64 vram_used = 0;    // peak device memory in use during the batch
    u64 vram_total = 0;   // total device memory
};
GpuRun gpu_last_run();

// clear the last-run record (CPU fallback calls this so no stale GPU line)
void gpu_clear_run();

// session-47: `bytrader gpu` — one device report block. The line carries
// "device    :" either way (present or the reason it is not).
std::string gpu_report();

}  // namespace byt
