// ByTrader — bytr.hpp: the .bytr format, creation, inspection and applying.
//
// .bytr v1 layout (all integers little-endian):
//   magic "BYTR" | u8 version=1 | u8 kind (0=file, 1=folder)
//   u8 flags (bit0 = payloads LZMA2-compressed; blob = props byte + stream,
//             0xFF props sentinel = stored raw)
//            (bit1 = up deltas present, bit2 = down deltas present)
//   u8 reserved=0 | u32 target_count
//   BASE: u16 verlen ver u16 namelen name u64 size sha[32]
//   TARGETS: same fields +
//            u8 has_up u8 has_down
//            u64 up_ofs up_len up_raw dn_ofs dn_len dn_raw
//            u32 entry_count (folder: manifest entries; file: 1)
//   PAYLOADS at absolute offsets.
//
// Direction semantics (identical serialization both ways): a payload
// transforms the FROM state into the TO state. up: from=base, to=target.
// down: from=target, to=base. Every state is identified by its SHA-256
// (file bytes, or folder manifest hash). Nothing is patched unless the
// local state hashes to the recorded FROM value.
#pragma once
#include "util.hpp"

namespace byt {

struct Desc {
    std::string ver;
    std::string name;
    u64 size = 0;
    u8 sha[32] = {0};
};

struct Target {
    Desc desc;
    bool has_up = false, has_down = false;
    u64 up_ofs = 0, up_len = 0, up_raw = 0;
    u64 dn_ofs = 0, dn_len = 0, dn_raw = 0;
    u32 entry_count = 0;
};

struct Bytr {
    u8 kind = 0;
    u8 format_version = 1;
    bool compressed = false;
    bool has_up = false, has_down = false;
    Desc base;
    std::vector<Target> targets;
    u64 file_size = 0;
    // v2: WHERE the patched thing lived when the patch was made — the full
    // path from the disk root down to the containing folder (file kind) or
    // the patched folder itself (folder kind), e.g. "C:/Games/game-is-me2".
    // A HINT for resolution only: the SHA-256 decides everything.
    std::string root_hint;
};

enum class Dir { Up, Down, Bi };

struct ResultPaths {
    std::vector<std::string> written;
    std::vector<std::string> deleted;
    std::vector<std::string> kept;
    std::vector<std::string> unknown;
};

// targets: (path, version) pairs in creation order
std::vector<u8> create_file(const std::string& base_path,
                            const std::string& base_ver,
                            const std::vector<std::pair<std::string, std::string>>& targets,
                            Dir dir, bool compress);
std::vector<u8> create_folder(const std::string& base_path,
                              const std::string& base_ver,
                              const std::vector<std::pair<std::string, std::string>>& targets,
                              Dir dir, bool compress);

Bytr parse(const std::string& path);
std::string info_string(const Bytr& b, const std::string& path);

// force: 0 = auto by hash, 1 = update, 2 = downgrade
ResultPaths apply(const Bytr& b, const std::string& bytr_path,
                  const std::string& what, int force,
                  const std::string& want_version);

// folder manifest: files (relative path -> sha) sorted, total size,
// manifest hash over "path\x1fsha\n" lines
struct FileHash {
    std::string rel;
    u8 sha[32];
};
std::vector<u8> folder_manifest_hash(const std::string& dir,
                                     std::vector<FileHash>* out_files = nullptr,
                                     u64* out_size = nullptr);

std::string default_result_path(const std::string& base_path);
std::string resolve_result_path(const std::string& base_path,
                                const std::string& result_arg);
std::string hash_disp16(const u8* s);

// internal (shared between bytr.cpp and bytr2.cpp)
enum { OP_KEEP = 0, OP_PATCH = 1, OP_ADD = 2, OP_DELETE = 3 };
void r_desc(const u8* p, size_t& o, size_t n, Desc& d);
std::string r_str(const u8* p, size_t& o, size_t n);
std::vector<u8> blob_decode(const Bytr& b, const u8* p, u64 len);

}  // namespace byt
