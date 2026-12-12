// ByTrader — lzma2.cpp: LZMA2 (de)compression over the vendored SDK.
#include "lzma2.hpp"

extern "C" {
#include "7zTypes.h"
#include "Alloc.h"
#include "Lzma2Enc.h"
#include "Lzma2Dec.h"
}

namespace byt {

namespace {

void* SzAllocImpl(ISzAllocPtr p, size_t size) {
    (void)p;
    return malloc(size);
}
void SzFreeImpl(ISzAllocPtr p, void* addr) {
    (void)p;
    free(addr);
}
const ISzAlloc g_alloc = {SzAllocImpl, SzFreeImpl};

// context-carrying sink: iface must be the first member
struct Sink {
    ISeqOutStream base;
    std::vector<u8>* out;
};
size_t sink_write(const ISeqOutStream* p, const void* buf, size_t size) {
    Sink* s = const_cast<Sink*>(reinterpret_cast<const Sink*>(p));
    const u8* b = reinterpret_cast<const u8*>(buf);
    s->out->insert(s->out->end(), b, b + size);
    return size;
}

}  // namespace

std::vector<u8> lz2_compress(const u8* data, size_t n, u8& props_out) {
    if (n == 0) {
        props_out = 0;
        return {};
    }
    CLzma2EncHandle enc = Lzma2Enc_Create(&g_alloc, &g_alloc);
    if (!enc) throw Fail("LZMA2: encoder allocation failed");
    std::vector<u8> out;
    Sink sink;
    sink.base.Write = sink_write;
    sink.out = &out;
    CLzma2EncProps props;
    Lzma2EncProps_Init(&props);
    props.lzmaProps.level = 9;         // -9
    props.lzmaProps.writeEndMark = 1;  // explicit end marker: truncation-safe
    props.numTotalThreads = 1;         // deterministic, single-threaded
    props.numBlockThreads_Reduced = 1;
    props.numBlockThreads_Max = 1;
    if (Lzma2Enc_SetProps(enc, &props) != SZ_OK) {
        Lzma2Enc_Destroy(enc);
        throw Fail("LZMA2: bad encoder props");
    }
    props_out = Lzma2Enc_WriteProperties(enc);
    SRes r = Lzma2Enc_Encode2(enc, &sink.base, nullptr, nullptr, nullptr,
                              data, n, nullptr);
    Lzma2Enc_Destroy(enc);
    if (r != SZ_OK) throw Fail("LZMA2: encode failed");
    return out;
}

std::vector<u8> lz2_decompress(const u8* data, size_t n, u8 props,
                               size_t expected) {
    if (n == 0) {
        if (expected != 0) throw Fail("LZMA2: empty stream for non-empty blob");
        return {};
    }
    CLzma2Dec dec;
    Lzma2Dec_CONSTRUCT(&dec);
    if (Lzma2Dec_Allocate(&dec, props, &g_alloc) != SZ_OK) {
        throw Fail("LZMA2: decoder allocation failed");
    }
    std::vector<u8> out;
    try {
        Lzma2Dec_Init(&dec);
        out.reserve(expected ? expected : (n * 4 + 64));
        out.resize(expected ? expected : 1024 * 1024);
        SizeT src_ofs = 0;
        size_t total = 0;
        for (;;) {
            SizeT src_len = n - src_ofs;
            SizeT dst_len = out.size() - total;
            ELzmaStatus status = LZMA_STATUS_NOT_SPECIFIED;
            SRes r = Lzma2Dec_DecodeToBuf(&dec, out.data() + total, &dst_len,
                                          data + src_ofs, &src_len,
                                          LZMA_FINISH_ANY, &status);
            if (r != SZ_OK) throw Fail("LZMA2: decode failed (corrupt stream?)");
            src_ofs += src_len;
            total += dst_len;
            if (status == LZMA_STATUS_FINISHED_WITH_MARK ||
                status == LZMA_STATUS_MAYBE_FINISHED_WITHOUT_MARK)
                break;
            if (dst_len == 0 && src_len == 0)
                throw Fail("LZMA2: truncated stream (decoder stalled)");
            if (total == out.size()) {
                if (src_ofs >= n)
                    throw Fail("LZMA2: truncated stream (source exhausted "
                               "before end marker)");
                out.resize(out.size() * 2 + 1024 * 1024);
            }
        }
        out.resize(total);
    } catch (...) {
        Lzma2Dec_Free(&dec, &g_alloc);
        throw;
    }
    Lzma2Dec_Free(&dec, &g_alloc);
    if (expected && out.size() != expected)
        throw Fail("LZMA2: decoded size mismatch (" +
                   std::to_string(out.size()) + " != " +
                   std::to_string(expected) + ")");
    return out;
}

}  // namespace byt
