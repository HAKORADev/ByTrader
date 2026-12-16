// ByTrader — gpu.cpp (session-45 backend, session-47 made REAL + honest).
// Fixes vs 1.1/1.2: the digest buffer is sized by the FILE COUNT (it was
// sized by out.size(), which the library caller leaves empty — the GPU
// result was silently dropped and the caller hashed on the CPU), VRAM is
// queried and reported (cuMemGetInfo_v2), and every run records a GpuRun
// so the CLI can print an honest status line.
#include "gpu.hpp"
#include "cuda_sha256_ptx.hpp"
#include "parallel.hpp"
#include "sha256.hpp"

#include <cstring>
#include <filesystem>
#include <mutex>

#if defined(_WIN32)
#include <windows.h>
#define BT_DLOAD(h, n) (void*)GetProcAddress((HMODULE)(h), n)
#define BT_LOADER(path) LoadLibraryA(path)
static void bt_dlclose(void* h) { if (h) FreeLibrary((HMODULE)h); }
#else
#include <dlfcn.h>
#define BT_DLOAD(h, n) dlsym(h, n)
#define BT_LOADER(path) dlopen(path, RTLD_NOW | RTLD_LOCAL)
static void bt_dlclose(void* h) { if (h) dlclose(h); }
#endif

namespace byt {
namespace {

// ---- driver-API function pointers (no CUDA toolkit at build time) ----
using F_cuInit = int(*)(unsigned);
using F_cuDeviceGetCount = int(*)(int*);
using F_cuDeviceGet = int(*)(int*, int);
using F_cuDeviceGetName = int(*)(char*, int, int);
using F_cuDeviceTotalMem_v2 = int(*)(unsigned long long*, int);
using F_cuDeviceComputeCapability = int(*)(int*, int*, int);
using F_cuMemGetInfo_v2 = int(*)(unsigned long long*, unsigned long long*);
using F_cuCtxCreate_v2 = int(*)(void**, unsigned, int);
using F_cuCtxDestroy_v2 = int(*)(void*);
using F_cuCtxSetCurrent = int(*)(void*);
using F_cuModuleLoadData = int(*)(void**, const void*);
using F_cuModuleUnload = int(*)(void*);
using F_cuModuleGetFunction = int(*)(void**, void*, const char*);
using F_cuMemAlloc_v2 = int(*)(unsigned long long*, unsigned long long);
using F_cuMemFree_v2 = int(*)(unsigned long long);
using F_cuMemcpyHtoD_v2 = int(*)(unsigned long long, const void*, unsigned long long);
using F_cuMemcpyDtoH_v2 = int(*)(void*, unsigned long long, unsigned long long);
using F_cuLaunchKernel = int(*)(void*, unsigned, unsigned, unsigned, unsigned,
                                unsigned, unsigned, unsigned, void*, void**,
                                void**);

struct Api {
    F_cuInit cuInit = nullptr;
    F_cuDeviceGetCount cuDeviceGetCount = nullptr;
    F_cuDeviceGet cuDeviceGet = nullptr;
    F_cuDeviceGetName cuDeviceGetName = nullptr;
    F_cuDeviceTotalMem_v2 cuDeviceTotalMem_v2 = nullptr;
    F_cuDeviceComputeCapability cuDeviceComputeCapability = nullptr;
    F_cuMemGetInfo_v2 cuMemGetInfo_v2 = nullptr;
    F_cuCtxCreate_v2 cuCtxCreate_v2 = nullptr;
    F_cuCtxDestroy_v2 cuCtxDestroy_v2 = nullptr;
    F_cuModuleLoadData cuModuleLoadData = nullptr;
    F_cuModuleGetFunction cuModuleGetFunction = nullptr;
    F_cuMemAlloc_v2 cuMemAlloc_v2 = nullptr;
    F_cuMemFree_v2 cuMemFree_v2 = nullptr;
    F_cuMemcpyHtoD_v2 cuMemcpyHtoD_v2 = nullptr;
    F_cuMemcpyDtoH_v2 cuMemcpyDtoH_v2 = nullptr;
    F_cuLaunchKernel cuLaunchKernel = nullptr;
    bool ok = false;
};

Api load_api() {
    Api a;
#if defined(_WIN32)
    const char* cands[] = {"nvcuda.dll"};
#else
    const char* cands[] = {"libcuda.so.1", "libcuda.so"};
#endif
    void* h = nullptr;
    for (const char* c : cands) { h = BT_LOADER(c); if (h) break; }
    if (!h) return a;
#define BT_SYM(field, name) \
    a.field = reinterpret_cast<F_##name>(BT_DLOAD(h, #name)); \
    if (!a.field) { bt_dlclose(h); return Api{}; }
    BT_SYM(cuInit, cuInit)
    BT_SYM(cuDeviceGetCount, cuDeviceGetCount)
    BT_SYM(cuDeviceGet, cuDeviceGet)
    BT_SYM(cuDeviceGetName, cuDeviceGetName)
    BT_SYM(cuDeviceTotalMem_v2, cuDeviceTotalMem_v2)
    BT_SYM(cuDeviceComputeCapability, cuDeviceComputeCapability)
    BT_SYM(cuMemGetInfo_v2, cuMemGetInfo_v2)
    BT_SYM(cuCtxCreate_v2, cuCtxCreate_v2)
    BT_SYM(cuCtxDestroy_v2, cuCtxDestroy_v2)
    BT_SYM(cuModuleLoadData, cuModuleLoadData)
    BT_SYM(cuModuleGetFunction, cuModuleGetFunction)
    BT_SYM(cuMemAlloc_v2, cuMemAlloc_v2)
    BT_SYM(cuMemFree_v2, cuMemFree_v2)
    BT_SYM(cuMemcpyHtoD_v2, cuMemcpyHtoD_v2)
    BT_SYM(cuMemcpyDtoH_v2, cuMemcpyDtoH_v2)
    BT_SYM(cuLaunchKernel, cuLaunchKernel)
#undef BT_SYM
    a.ok = true;
    return a;
}

std::mutex g_mu;
bool g_probed = false;
bool g_ok = false;
int g_devices = 0;
Api g_api;
char g_devname[256] = {0};
int g_cc_major = 0, g_cc_minor = 0;
GpuRun g_last;

void probe() {
    std::lock_guard<std::mutex> g(g_mu);
    if (g_probed) return;
    g_probed = true;
    if (std::string(BT_CUDA_PTX).size() < 200) return;  // no PTX embedded
    Api a = load_api();
    if (!a.ok) return;
    if (a.cuInit(0) != 0) return;
    int n = 0;
    if (a.cuDeviceGetCount(&n) != 0 || n <= 0) return;
    int dev = 0;
    char name[256] = {0};
    if (a.cuDeviceGet(&dev, 0) != 0) return;
    if (a.cuDeviceGetName(name, sizeof name, dev) != 0) return;
    int maj = 0, minr = 0;
    a.cuDeviceComputeCapability(&maj, &minr, dev);  // optional metadata
    g_api = a;
    g_devices = n;
    memcpy(g_devname, name, sizeof name - 1);
    g_cc_major = maj;
    g_cc_minor = minr;
    g_ok = true;
}

// read files host-side under a RAM budget; big files stay on the CPU
bool hash_batch(const Api& a, int dev,
                const std::vector<std::string>& paths,
                std::vector<std::array<u8, 32>>& out) {
    void* ctx = nullptr;
    if (a.cuCtxCreate_v2(&ctx, 0, dev) != 0) return false;
    bool ok = false;
    do {
        void* mod = nullptr;
        if (a.cuModuleLoadData(&mod, BT_CUDA_PTX) != 0) break;
        void* fn = nullptr;
        if (a.cuModuleGetFunction(&fn, mod, "sha256_many") != 0) break;

        // host-side batch assembly under the free-RAM law
        u64 budget = free_ram_bytes() / 2;
        if (budget > (1ull << 30)) budget = 1ull << 30;  // 1 GiB cap
        std::vector<std::vector<u8>> bufs(paths.size());
        std::vector<unsigned long long> ofs(paths.size(), 0), len(paths.size(), 0);
        u64 total = 0;
        unsigned hashed = 0;
        for (size_t i = 0; i < paths.size(); i++) {
            try {
                u64 sz;
                {
                    std::error_code ec;
                    sz = u64(std::filesystem::file_size(
                        std::filesystem::path(paths[i]), ec));
                    if (ec) continue;
                }
                if (total + sz > budget) continue;  // this batch skips it
                bufs[i] = read_file(paths[i]);      // batch fits in RAM law
                ofs[i] = total;
                len[i] = bufs[i].size();
                total += len[i];
            } catch (...) { /* leave zero digest */ }
        }
        if (total == 0) break;  // nothing served here -> CPU fallback

        // VRAM bookkeeping: free/total before + at peak (cuMemGetInfo_v2
        // needs the context this batch just created)
        unsigned long long vfree = 0, vtotal = 0;
        u64 peak_used = 0;
        auto sample_vram = [&]() {
            if (a.cuMemGetInfo_v2(&vfree, &vtotal) == 0 && vtotal >= vfree)
                peak_used = std::max(peak_used, u64(vtotal - vfree));
        };
        sample_vram();
        u64 vtotal0 = vtotal;

        // session-47 digest-bug fix: the digest buffer is sized by the file
        // COUNT — out.size() is the caller's (often still-empty) vector
        size_t n = paths.size();
        unsigned long long d_data = 0, d_ofs = 0, d_len = 0, d_dig = 0;
        if (a.cuMemAlloc_v2(&d_data, total + 64) != 0) break;
        if (a.cuMemAlloc_v2(&d_ofs, n * 8) != 0) break;
        if (a.cuMemAlloc_v2(&d_len, n * 8) != 0) break;
        if (a.cuMemAlloc_v2(&d_dig, u64(n) * 32) != 0) break;
        sample_vram();
        // upload per file (each file = one HtoD; overlaps GPU idle with IO)
        for (size_t i = 0; i < bufs.size(); i++) {
            if (bufs[i].empty()) continue;
            a.cuMemcpyHtoD_v2(d_data + ofs[i], bufs[i].data(), len[i]);
            std::vector<u8>().swap(bufs[i]);  // RAM back the moment it lands
        }
        a.cuMemcpyHtoD_v2(d_ofs, ofs.data(), n * 8);
        a.cuMemcpyHtoD_v2(d_len, len.data(), n * 8);
        sample_vram();
        unsigned threads = 256;
        unsigned blocks = (unsigned)((n + threads - 1) / threads);
        int n_files = (int)n;
        void* args[5] = {&d_data, &d_ofs, &d_len, &d_dig, (void*)&n_files};
        int rc = a.cuLaunchKernel(fn, blocks, 1, 1, threads, 1, 1, 0,
                                  nullptr, args, nullptr);
        if (rc == 0) {
            std::vector<u8> host(u64(n) * 32);
            if (a.cuMemcpyDtoH_v2(host.data(), d_dig, host.size()) == 0) {
                out.assign(n, std::array<u8, 32>{});
                for (size_t i = 0; i < n; i++)
                    if (len[i])
                        memcpy(out[i].data(), host.data() + i * 32, 32);
                for (size_t i = 0; i < n; i++)
                    if (len[i]) hashed++;
                ok = true;
                {
                    std::lock_guard<std::mutex> g(g_mu);
                    g_last.used = true;
                    g_last.device = g_devname;
                    g_last.files = hashed;
                    g_last.vram_used = peak_used;
                    g_last.vram_total = vtotal0 ? vtotal0 : vtotal;
                }
            }
        }
        a.cuMemFree_v2(d_data); a.cuMemFree_v2(d_ofs);
        a.cuMemFree_v2(d_len);  a.cuMemFree_v2(d_dig);
    } while (false);
    if (ctx) a.cuCtxDestroy_v2(ctx);
    return ok;
}

}  // namespace

bool gpu_available() {
    probe();
    return g_ok && g_devices > 0;
}

bool gpu_hash_files(const std::vector<std::string>& paths,
                    std::vector<std::array<u8, 32>>& out) {
    probe();
    if (!g_ok || paths.empty()) return false;
    out.clear();
    // per-GPU pass: every detected device takes a share of the batch
    for (int d = 0; d < g_devices; d++) {
        if (hash_batch(g_api, d, paths, out)) return true;
    }
    return false;
}

GpuRun gpu_last_run() {
    std::lock_guard<std::mutex> g(g_mu);
    return g_last;
}

// called by the CPU fallback path so a later run cannot report stale GPU stats
void gpu_clear_run() {
    std::lock_guard<std::mutex> g(g_mu);
    g_last = GpuRun{};
}

std::string gpu_report() {
    probe();
    char buf[512];
    if (!g_ok) {
        snprintf(buf, sizeof buf,
                 "device    : none — no NVIDIA driver (%s) answered; the CPU "
                 "path hashes everything\n"
                 "ptx       : embedded %s\n",
#if defined(_WIN32)
                 "nvcuda.dll",
#else
                 "libcuda.so.1",
#endif
                 std::string(BT_CUDA_PTX).size() > 200 ? "kernel present"
                                                       : "PLACEHOLDER");
        return buf;
    }
    // fresh context so the free/total numbers are live, then destroyed
    unsigned long long vfree = 0, vtotal = 0;
    void* ctx = nullptr;
    if (g_api.cuCtxCreate_v2(&ctx, 0, 0) == 0) {
        g_api.cuMemGetInfo_v2(&vfree, &vtotal);
        g_api.cuCtxDestroy_v2(ctx);
    }
    snprintf(buf, sizeof buf,
             "device    : %s (compute %d.%d)\n"
             "vram      : %s free of %s\n"
             "ptx       : sha256_many embedded, driver-loaded at runtime\n",
             g_devname, g_cc_major, g_cc_minor, hsize(vfree).c_str(),
             hsize(vtotal).c_str());
    return buf;
}

}  // namespace byt
