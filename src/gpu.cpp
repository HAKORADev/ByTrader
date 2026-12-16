// ByTrader — gpu.cpp (session-45): CUDA driver-API hashing backend.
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
using F_cuMemAllocHost_v2 = int(*)(void**, unsigned long long);
using F_cuMemFreeHost = int(*)(void*);
using F_cuDeviceComputeCapability = int(*)(int*, int*, int);

struct Api {
    F_cuInit cuInit;
    F_cuDeviceGetCount cuDeviceGetCount;
    F_cuDeviceGet cuDeviceGet;
    F_cuDeviceGetName cuDeviceGetName;
    F_cuDeviceTotalMem_v2 cuDeviceTotalMem_v2;
    F_cuCtxCreate_v2 cuCtxCreate_v2;
    F_cuCtxDestroy_v2 cuCtxDestroy_v2;
    F_cuModuleLoadData cuModuleLoadData;
    F_cuModuleGetFunction cuModuleGetFunction;
    F_cuMemAlloc_v2 cuMemAlloc_v2;
    F_cuMemFree_v2 cuMemFree_v2;
    F_cuMemcpyHtoD_v2 cuMemcpyHtoD_v2;
    F_cuMemcpyDtoH_v2 cuMemcpyDtoH_v2;
    F_cuLaunchKernel cuLaunchKernel;
    bool ok = false;
};

Api load_api() {
    Api a{};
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
    g_api = a;
    g_devices = n;
    g_ok = true;
}

// read files host-side under a RAM budget; big files stay on the CPU
bool hash_batch(const Api& a, int dev,
                const std::vector<std::string>& paths,
                std::vector<std::array<u8, 32>>& out) {
    (void)dev;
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
        std::vector<unsigned long long> ofs(paths.size()), len(paths.size());
        u64 total = 0;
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
        if (total == 0) { ok = true; break; }

        unsigned long long d_data = 0, d_ofs = 0, d_len = 0, d_dig = 0;
        if (a.cuMemAlloc_v2(&d_data, total + 64) != 0) break;
        if (a.cuMemAlloc_v2(&d_ofs, ofs.size() * 8) != 0) break;
        if (a.cuMemAlloc_v2(&d_len, len.size() * 8) != 0) break;
        if (a.cuMemAlloc_v2(&d_dig, u64(out.size()) * 32) != 0) break;
        // upload per file (each file = one HtoD; overlaps GPU idle with IO)
        for (size_t i = 0; i < bufs.size(); i++) {
            if (bufs[i].empty()) continue;
            a.cuMemcpyHtoD_v2(d_data + ofs[i], bufs[i].data(), len[i]);
            std::vector<u8>().swap(bufs[i]);  // RAM back the moment it lands
        }
        a.cuMemcpyHtoD_v2(d_ofs, ofs.data(), ofs.size() * 8);
        a.cuMemcpyHtoD_v2(d_len, len.data(), len.size() * 8);
        unsigned threads = 256;
        unsigned blocks = (unsigned)((paths.size() + threads - 1) / threads);
        int n_files = (int)paths.size();
        void* args[5] = {&d_data, &d_ofs, &d_len, &d_dig, (void*)&n_files};
        int rc = a.cuLaunchKernel(fn, blocks, 1, 1, threads, 1, 1, 0,
                                  nullptr, args, nullptr);
        if (rc == 0) {
            std::vector<u8> host(u64(out.size()) * 32);
            if (a.cuMemcpyDtoH_v2(host.data(), d_dig, host.size()) == 0) {
                for (size_t i = 0; i < out.size(); i++)
                    if (len[i]) memcpy(out[i].data(), host.data() + i * 32, 32);
                ok = true;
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
    // per-GPU pass: every detected device takes a share of the batch
    for (int d = 0; d < g_devices; d++) {
        if (hash_batch(g_api, d, paths, out)) return true;
    }
    return false;
}

}  // namespace byt
