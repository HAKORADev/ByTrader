// ByTrader — delta.cpp: rolling-hash binary diff (copy/literal encoder).
//
// Strategy (rsync/xdelta family, deterministic):
//   - index the base: 24-byte rolling Rabin-Karp window hashed at every
//     STRIDE-th position (STRIDE adapts so the table stays ~O(base/8))
//   - walk the target: at each position look up the rolling hash, verify
//     candidates by memcmp, extend the best match forward (and backward
//     into pending literals), emit COPY; otherwise buffer a literal byte
//   - MIN_COPY: a match must be >= the window (24) to beat a literal
//   - identical files encode to a single COPY (near-zero payload)
//
// session-47 index: a FLAT open-addressing table (u64 position + u32
// hash-high per slot, linear probing) replaces the unordered_map of
// vectors — same candidate set and the same ascending candidate order, a
// fraction of the RAM (no per-key node/vector allocations), several times
// faster to build. Equal-hash entries stay contiguous in their probe run,
// so a probe-to-empty walk still sees every candidate of a hash.
//
// session-47 applier: FILE* I/O (no iostream locale layer) plus a
// one-slot read-ahead thread per long COPY run — the next sequential
// piece is read from disk while the main thread hashes/writes the
// current one. Non-sequential seeks fall back to a direct read and
// realign the prefetcher. All FILE* use is mutex-guarded, the reader
// thread is joined BEFORE the file is closed (RAII — no path can close
// under a live read), and the read piece is capped at 8 MiB so the RAM
// law (T17) holds regardless of the free-RAM chunk size.
#include "delta.hpp"
#include "sha256.hpp"
#include <algorithm>
#include <array>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <thread>
#include <vector>

namespace byt {

namespace {

constexpr size_t WIN = 24;      // rolling window / minimum match
constexpr u64 HB = 0x100000001b3ULL;  // polynomial base (prime > 255)
// HB^(WIN-1) — the weight of the leading byte, used when sliding
static const u64 HB_W1 = [] {
    u64 v = 1;
    for (size_t k = 1; k < WIN; k++) v *= HB;
    return v;
}();

inline u64 seed_hash(const u8* p, size_t pos) {
    // h = sum p[pos+k] * HB^(WIN-1-k)  (mod 2^64)
    u64 h = 0;
    for (size_t k = 0; k < WIN; k++)
        h = h * HB + p[pos + k];
    return h;
}

// slide the window one byte forward: drop out_byte, add in_byte
inline u64 roll_hash(u64 h, u8 out_byte, u8 in_byte) {
    return (h - u64(out_byte) * HB_W1) * HB + u64(in_byte);
}

inline void put_u64(std::vector<u8>& v, u64 x) {
    for (int i = 0; i < 8; i++) v.push_back(u8(x >> (8 * i)));
}
inline u64 get_u64(const u8* p, size_t& o, size_t n) {
    if (o + 8 > n) throw Fail("delta ops truncated");
    u64 x = 0;
    for (int i = 7; i >= 0; i--) x = (x << 8) | p[o + i];
    o += 8;
    return x;
}

inline int bt_fseek64(FILE* f, u64 off) {
#if defined(_WIN32)
    return _fseeki64(f, static_cast<long long>(off), SEEK_SET);
#else
    return fseeko(f, off_t(off), SEEK_SET);
#endif
}

// ---- flat open-addressing index -------------------------------------
constexpr u64 NO_POS = ~u64(0);
struct FlatIndex {
    std::vector<u64> pos;
    std::vector<u32> hi;
    u64 mask = 0;

    void build(const u8* base, size_t base_n, size_t stride) {
        size_t want = base_n / stride + 1;
        size_t slots = 16;
        while (slots < want * 2) slots <<= 1;  // load factor <= 0.5
        pos.assign(slots, NO_POS);
        hi.assign(slots, 0);
        mask = u64(slots - 1);
        if (base_n < WIN) return;
        u64 h = seed_hash(base, 0);
        for (size_t i = 0; i + WIN <= base_n; i++) {
            if (i % stride == 0) insert(h, u64(i));
            if (i + WIN < base_n)
                h = roll_hash(h, base[i], base[i + WIN]);
        }
    }
    inline void insert(u64 h, u64 p) {
        u32 hw = u32(h >> 32);
        size_t s = size_t(h & mask);
        while (pos[s] != NO_POS) s = (s + 1) & size_t(mask);
        pos[s] = p;
        hi[s] = hw;
    }
    // visit every entry with the matching hash-high (probe to empty);
    // the callback verifies by memcmp, so u32 filter collisions are safe
    template <class F>
    inline void for_each(u64 h, F&& f) const {
        u32 hw = u32(h >> 32);
        size_t s = size_t(h & mask);
        while (pos[s] != NO_POS) {
            if (hi[s] == hw) f(pos[s]);
            s = (s + 1) & size_t(mask);
        }
    }
};

// ---- read-ahead thread ----------------------------------------------
constexpr u64 READ_PIECE = 8u << 20;  // lookahead + read piece (RAM law)
struct ReadAhead {
    std::thread th;
    std::mutex mu;
    std::condition_variable cv;
    FILE* f = nullptr;
    std::vector<char> slot[2];
    u64 off[2] = {0, 0};
    size_t len[2] = {0, 0};
    bool ready[2] = {false, false};
    int fill = 0;            // slot the producer will load next
    u64 want = 0;            // offset the consumer asked to prefetch
    bool want_valid = false;
    bool stop = false;
    bool failed = false;
    std::string err;

    void start(FILE* fp, u64 first_off) {
        f = fp;
        slot[0].resize(size_t(READ_PIECE));
        slot[1].resize(size_t(READ_PIECE));
        want = first_off;
        want_valid = true;
        th = std::thread([this] { loop(); });
    }
    void loop() {
        for (;;) {
            std::unique_lock<std::mutex> lk(mu);
            cv.wait(lk, [&] {
                return stop || failed ||
                       (want_valid && !ready[fill]);
            });
            if (stop || failed) return;
            int s = fill;
            u64 o = want;
            // FILE* is shared — all I/O happens under the lock
            if (bt_fseek64(f, o) != 0) {
                failed = true;
                err = "read-ahead: seek failed";
                cv.notify_all();
                return;
            }
            size_t got = fread(slot[s].data(), 1, slot[s].size(), f);
            int fe = ferror(f);
            if (fe) {
                failed = true;
                err = "read-ahead: base read failed";
                cv.notify_all();
                return;
            }
            off[s] = o;
            len[s] = got;
            ready[s] = true;
            fill = s ^ 1;
            if (got < slot[s].size()) {
                want_valid = false;  // eof: nothing more to fetch
            } else {
                want = o + got;
                want_valid = true;
            }
            cv.notify_all();
        }
    }
    // consumer: copy `want_len` bytes of base at `at` into *out_buf and
    // return them. Uses a prefetched slot when it matches (copied out, so
    // the slot can refill immediately — the producer never races the
    // consumer's hash/write); otherwise reads synchronously (under the
    // lock) and realigns the prefetcher.
    const char* fetch(u64 at, size_t want_len, std::vector<char>* out_buf) {
        std::unique_lock<std::mutex> lk(mu);
        for (;;) {
            if (failed) throw Fail(err);
            for (int i = 0; i < 2; i++) {
                if (ready[i] && off[i] == at && len[i] >= want_len) {
                    out_buf->resize(want_len);
                    memcpy(out_buf->data(), slot[i].data(), want_len);
                    ready[i] = false;
                    // announce the next piece behind the one just consumed
                    want = at + want_len;
                    want_valid = true;
                    cv.notify_one();
                    return out_buf->data();
                }
            }
            // no matching prefetch: direct read into the caller's buffer
            if (bt_fseek64(f, at) != 0) throw Fail("apply: base seek failed");
            out_buf->resize(want_len);
            size_t got = fread(out_buf->data(), 1, want_len, f);
            if (got != want_len || ferror(f))
                throw Fail("apply: short base read");
            want = at + got;
            want_valid = true;
            cv.notify_one();
            return out_buf->data();
        }
    }
    void shutdown() {
        {
            std::lock_guard<std::mutex> lk(mu);
            stop = true;
        }
        cv.notify_all();
        if (th.joinable()) th.join();  // the owner closes the file AFTER this
    }
};

}  // namespace

std::vector<u8> delta_encode(const u8* base, size_t base_n,
                             const u8* target, size_t target_n) {
    std::vector<u8> ops;
    if (base_n == 0 && target_n == 0) return ops;

    // whole-file fast path
    if (base_n == target_n && (base_n == 0 || memcmp(base, target, base_n) == 0)) {
        ops.push_back(1);
        put_u64(ops, 0);
        put_u64(ops, base_n);
        return ops;
    }

    // sparse index of base windows (flat table, session-47)
    size_t stride = 1;
    while (base_n / stride > (24u << 20) / 8)  // cap table ~3M entries
        stride *= 2;
    if (stride < 4 && base_n > (1u << 20)) stride = 4;
    FlatIndex idx;
    idx.build(base, base_n, stride);

    std::vector<u8> lit;
    size_t i = 0;
    u64 h = 0;
    bool have_h = false;
    const size_t MAX_EXT = 16u << 20;  // extend a match at most 16 MB per step
    while (i < target_n) {
        size_t best_ofs = 0, best_len = 0;
        if (base_n >= WIN && target_n - i >= 1) {
            // (re)compute the rolling hash lazily
            if (!have_h) {
                size_t take = target_n - i < WIN ? target_n - i : WIN;
                if (take == WIN) {
                    h = seed_hash(target, i);
                    have_h = true;
                }
            }
            if (have_h) {
                idx.for_each(h, [&](u64 cand) {
                    // verify + extend forward
                    size_t k = 0;
                    while (cand + k < base_n && i + k < target_n &&
                           base[cand + k] == target[i + k] && k < MAX_EXT)
                        k++;
                    if (k > best_len) {
                        best_len = k;
                        best_ofs = cand;
                    }
                });
                if (best_len >= MAX_EXT) { /* long run found */ }
            }
        }
        if (best_len >= WIN) {
            // extend backward into pending literals (tighter patch)
            size_t back = 0;
            while (back < lit.size() && best_ofs > back &&
                   base[best_ofs - back - 1] == lit[lit.size() - back - 1])
                back++;
            if (back) {
                best_ofs -= back;
                best_len += back;
                lit.resize(lit.size() - back);
            }
            if (!lit.empty()) {
                ops.push_back(0);
                put_u64(ops, lit.size());
                ops.insert(ops.end(), lit.begin(), lit.end());
                lit.clear();
            }
            ops.push_back(1);
            put_u64(ops, best_ofs);
            put_u64(ops, best_len);
            i += best_len - back;  // the back bytes were already consumed
            have_h = false;  // re-seed at the new position
        } else {
            lit.push_back(target[i]);
            i++;
            // keep the rolling window current: drop target[i-1],
            // add target[i+WIN-1]
            if (have_h) {
                if (i + WIN <= target_n)
                    h = roll_hash(h, target[i - 1], target[i + WIN - 1]);
                else
                    have_h = false;
            }
        }
    }
    if (!lit.empty()) {
        ops.push_back(0);
        put_u64(ops, lit.size());
        ops.insert(ops.end(), lit.begin(), lit.end());
    }
    return ops;
}

std::vector<u8> delta_apply(const u8* base, size_t base_n,
                            const std::vector<u8>& ops) {
    std::vector<u8> out;
    const u8* p = ops.data();
    size_t n = ops.size(), o = 0;
    while (o < n) {
        u8 tag = p[o++];
        if (tag == 0) {
            u64 len = get_u64(p, o, n);
            if (o + len > n) throw Fail("delta ops truncated (literal)");
            out.insert(out.end(), p + o, p + o + len);
            o += size_t(len);
        } else if (tag == 1) {
            u64 src = get_u64(p, o, n);
            u64 len = get_u64(p, o, n);
            if (src > base_n || src + len > base_n)
                throw Fail("delta ops reference outside base");
            out.insert(out.end(), base + src, base + src + len);
        } else {
            throw Fail("unknown delta op tag");
        }
    }
    return out;
}

std::array<u8, 32> delta_apply_stream(const std::string& base_path,
                                      const std::string& out_path,
                                      const std::vector<u8>& ops,
                                      const u8 expected_out[32],
                                      bool verify_expected,
                                      u64 chunk_size) {
    FILE* base = nullptr;
    FILE* out = nullptr;
    try {
        base = fopen(base_path.c_str(), "rb");
        if (!base) throw Fail("delta_apply_stream: cannot open base: " + base_path);
#if defined(_WIN32)
        if (_fseeki64(base, 0, SEEK_END) != 0)
            throw Fail("delta_apply_stream: cannot seek base");
        long long sz64 = _ftelli64(base);
#else
        if (fseeko(base, 0, SEEK_END) != 0)
            throw Fail("delta_apply_stream: cannot seek base");
        long long sz64 = ftello(base);
#endif
        if (sz64 < 0) throw Fail("delta_apply_stream: cannot size base");
        u64 base_n = u64(sz64);
        out = fopen(out_path.c_str(), "wb");
        if (!out) throw Fail("delta_apply_stream: cannot open out: " + out_path);

        if (chunk_size == 0) chunk_size = 4u << 20;
        u64 piece = chunk_size < READ_PIECE ? chunk_size : READ_PIECE;
        Sha256 s;
        const u8* p = ops.data();
        size_t n = ops.size(), o = 0;

        ReadAhead ra;
        bool ra_started = false;
        // start the prefetcher lazily at the first COPY (a literal-only
        // tail needs no reader thread)
        auto ensure_ra = [&](u64 first_off) {
            if (!ra_started) {
                ra.start(base, first_off);
                ra_started = true;
            }
        };
        // ALL exits join the reader thread BEFORE the files are closed
        struct Joiner {
            ReadAhead* r;
            bool armed = false;
            ~Joiner() { if (armed) r->shutdown(); }
        } joiner{&ra, false};

        std::vector<char> staging;   // direct-read buffer (reused)
        while (o < n) {
            u8 tag = p[o++];
            if (tag == 0) {
                u64 len = get_u64(p, o, n);
                if (o + len > n) throw Fail("delta ops truncated (literal)");
                // literals stream from the ops buffer in piece-size writes
                u64 left = len, off = o;
                while (left) {
                    u64 take = left < piece ? left : piece;
                    if (fwrite(p + off, 1, size_t(take), out) != take)
                        throw Fail("delta_apply_stream: write failed (disk full?)");
                    s.update(p + off, size_t(take));
                    off += take;
                    left -= take;
                }
                o += size_t(len);
            } else if (tag == 1) {
                u64 src = get_u64(p, o, n);
                u64 len = get_u64(p, o, n);
                if (base_n < src || base_n < src + len)
                    throw Fail("delta ops reference outside base");
                ensure_ra(src);
                joiner.armed = true;
                u64 left = len;
                while (left) {
                    u64 take = left < piece ? left : piece;
                    const char* d = ra.fetch(src, size_t(take), &staging);
                    if (fwrite(d, 1, size_t(take), out) != take)
                        throw Fail("delta_apply_stream: write failed (disk full?)");
                    s.update(reinterpret_cast<const u8*>(d), size_t(take));
                    src += take;
                    left -= take;
                }
            } else {
                throw Fail("unknown delta op tag");
            }
        }
        ra.shutdown();  // join before close — no read can outlive the file
        joiner.armed = false;
        if (fflush(out) != 0)
            throw Fail("delta_apply_stream: write failed (disk full?)");
        fclose(out);
        out = nullptr;
        fclose(base);
        base = nullptr;
        u8 d[32];
        s.finish(d);
        std::array<u8, 32> r;
        memcpy(r.data(), d, 32);
        if (verify_expected && memcmp(d, expected_out, 32) != 0) {
            std::remove(out_path.c_str());
            throw Fail(std::string("post-patch hash mismatch — output deleted "
                                   "(expected ") + hash_disp(expected_out) +
                       ", got " + hash_disp(d) + ")");
        }
        return r;
    } catch (...) {
        // exception path: the Joiner (still armed) joins the reader first,
        // then the files close — the thread can never touch a closed FILE*
        if (out) fclose(out);
        if (base) fclose(base);
        throw;
    }
}

}  // namespace byt
