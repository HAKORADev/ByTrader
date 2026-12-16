// ByTrader — parallel.hpp (session-45): bounded worker pool + free-RAM math.
// Laws:
// - hashing and diffing never hold a whole file in RAM: chunk size comes from
//   FREE RAM (not total), divided across workers, clamped to sane bounds;
// - file hashing parallelizes across FILES (each SHA-256 chain is serial);
// - the GPU backend (see gpu.hpp) takes the same work list when present.
#pragma once
#include "util.hpp"

#include <atomic>
#include <condition_variable>
#include <mutex>
#include <queue>
#include <thread>
#include <functional>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <unistd.h>
#endif

namespace byt {

// free RAM (not total) — the chunk-sizing law uses this, so a busy machine
// automatically gets smaller buffers instead of swapping
inline u64 free_ram_bytes() {
#if defined(_WIN32)
    MEMORYSTATUSEX m; m.dwLength = sizeof m;
    if (GlobalMemoryStatusEx(&m)) return u64(m.ullAvailPhys);
    return 256u << 20;
#else
    long pages = sysconf(_SC_AVPHYS_PAGES);
    long psz = sysconf(_SC_PAGESIZE);
    if (pages > 0 && psz > 0) return u64(pages) * u64(psz);
    return 256u << 20;
#endif
}

// worker count: all cores, capped so tiny machines stay sane
inline unsigned pool_threads() {
    unsigned n = std::thread::hardware_concurrency();
    if (n == 0) n = 2;
    if (n > 64) n = 64;
    return n;
}

// hash chunk size from free RAM: RAM/(4*workers) clamped to [1, 8] MiB
inline u64 hash_chunk_size() {
    u64 free_ram = free_ram_bytes();
    u64 per = free_ram / (u64(pool_threads()) * 4);
    const u64 MIN = 1u << 20, MAX = 8u << 20;
    if (per < MIN) per = MIN;
    if (per > MAX) per = MAX;
    return per;
}

// apply (patch writing) chunk size: RAM/(2*workers) clamped to [4, 32] MiB.
// A streaming applier needs no more — 32 MiB of buffer covers any disk speed.
inline u64 apply_chunk_size() {
    u64 free_ram = free_ram_bytes();
    u64 per = free_ram / (u64(pool_threads()) * 2);
    const u64 MIN = 4u << 20, MAX = 32u << 20;
    if (per < MIN) per = MIN;
    if (per > MAX) per = MAX;
    return per;
}

// session-45 small-file fast path: a file at or below this size goes through
// the in-memory applier (2x file size in RAM is bounded and faster than the
// stream setup); anything larger streams base-from-disk (RAM = ops + chunk).
inline u64 apply_stream_min() { return 32u << 20; }

// tiny fixed-size worker pool; run(fn) executes on a worker, waits for all
class Pool {
public:
    explicit Pool(unsigned n) : n_(n ? n : 1), next_(0), active_(0) {}
    // run f(i) for i in [0,count) across the pool, blocking until done
    void run(unsigned count, const std::function<void(unsigned)>& f) {
        if (count == 0) return;
        if (count == 1 || n_ == 1) { for (unsigned i = 0; i < count; i++) f(i); return; }
        std::atomic<unsigned> idx{0}, fail{0};
        std::exception_ptr err;
        std::mutex em;
        unsigned workers = count < n_ ? count : n_;
        std::vector<std::thread> ts;
        for (unsigned w = 0; w < workers; w++) {
            ts.emplace_back([&]() {
                for (;;) {
                    unsigned i = idx.fetch_add(1);
                    if (i >= count) break;
                    try { f(i); }
                    catch (...) {
                        std::lock_guard<std::mutex> g(em);
                        if (!err) err = std::current_exception();
                        fail.store(1);
                    }
                }
            });
        }
        for (auto& t : ts) t.join();
        if (fail.load() && err) std::rethrow_exception(err);
        (void)active_; (void)next_;
    }
private:
    unsigned n_, next_, active_;
};

}  // namespace byt
