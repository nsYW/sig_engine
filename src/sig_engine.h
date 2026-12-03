#pragma once
#include <cstddef>
#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

namespace sig_engine {

struct PeSection {
    const uint8_t* ptr             = nullptr;
    uint32_t       va              = 0;
    uint32_t       vsize           = 0;
    uint32_t       raw_size        = 0;
    uint32_t       characteristics = 0;
    char           name[9]{};

    uint32_t SpanSize() const {
        return (raw_size != 0 && raw_size < vsize) ? raw_size : vsize;
    }
    bool ContainsRva(uint32_t rva, size_t len = 1) const {
        if (!ptr || rva < va) return false;
        const uint64_t off = static_cast<uint64_t>(rva - va);
        return off + len <= SpanSize();
    }
};

struct RuntimeFn {
    uint32_t begin_rva = 0;
    uint32_t end_rva   = 0;
};

struct PeView {
    uintptr_t base           = 0;
    uint64_t  ptr_base       = 0;
    uint64_t  image_base     = 0;
    uint32_t  size_of_image  = 0;
    uint32_t  timestamp      = 0;
    uint32_t  checksum       = 0;
    uint32_t  import_dir_rva = 0;
    uint32_t  import_dir_sz  = 0;
    bool      valid          = false;
    // Parallel worker-thread scanning is unsafe under Windows Loader Lock (DllMain);
    // InitFromMappedImage defaults this to !is_live_relocated for deadlock safety.
    bool      allow_parallel = true;

    PeSection text{};
    PeSection rdata{};
    PeSection data{};
    PeSection pdata{};

    std::vector<PeSection> all_sections;
    std::vector<RuntimeFn> pdata_fns;

    bool InitFromMappedImage(uintptr_t module_base, bool is_live_relocated = true);

    bool LookupFunction(uint32_t rva, uint32_t& out_begin, uint32_t& out_end) const;
    bool IsTextRva(uint32_t rva, size_t len = 1) const { return text.ContainsRva(rva, len); }
    bool IsRdataRva(uint32_t rva, size_t len = 1) const { return rdata.ContainsRva(rva, len); }
    bool IsDataRva(uint32_t rva, size_t len = 1) const { return data.ContainsRva(rva, len); }

    const uint8_t* RvaToPtr(uint32_t rva, size_t min_bytes = 1) const;
    bool ReadU32(uint32_t rva, uint32_t& out) const;
    bool ReadU64(uint32_t rva, uint64_t& out) const;
    bool ReadPtrRva(uint32_t rva, uint32_t& out_target_rva) const;

    uint32_t ResolveIatSlot(const char* dll_name_ci, const char* func_name) const;

    uint32_t FindUniqueStringRdata(const char* str, size_t len_with_nul) const;
};

struct AobPattern {
    uint32_t       id         = 0;
    const uint8_t* bytes      = nullptr;
    const uint8_t* mask       = nullptr;
    uint16_t       len        = 0;
    uint8_t        anchor_off = 0;
    uint8_t        anchor_len = 0;
};

struct AobHitList {
    uint32_t id        = 0;
    uint32_t hit_count = 0;
    uint32_t first_rva = 0;
    uint32_t second_rva = 0;
};

class MultiAobScanner {
public:
    void Clear();
    void Reserve(size_t n);
    void AddPattern(uint32_t id, const uint8_t* bytes, const uint8_t* mask, uint16_t len);

    size_t ScanEntryPatterns(const PeView& pe, std::vector<AobHitList>& out_hits) const;

    void ScanBodyPatterns(const PeView& pe, std::vector<AobHitList>& out_hits) const;

    size_t PatternCount() const { return patterns_.size(); }

private:
    std::vector<AobPattern> patterns_;
};

size_t ScanScopedAob(const PeView& pe,
                     uint32_t fn_begin,
                     uint32_t fn_end,
                     const uint8_t* pat,
                     const uint8_t* mask,
                     size_t pat_len,
                     uint32_t* out_hits,
                     size_t max_hits);

class ReversePtrScanner {
public:
    static void BatchFindQwords(const PeView& pe,
                                const PeSection& sec,
                                const uint64_t* needles,
                                size_t needle_count,
                                std::vector<std::vector<uint32_t>>& out_hits);
};

struct RipXrefHit {
    uint32_t insn_rva   = 0;
    uint32_t fn_begin   = 0;
    uint32_t target_rva = 0;
    uint8_t  opcode     = 0;
};

void BatchFindRipXrefs(const PeView& pe,
                       const uint32_t* target_rvas,
                       size_t target_count,
                       std::vector<std::vector<RipXrefHit>>& out_hits);

class RttiIndex {
public:
    bool Build(const PeView& pe);
    const std::vector<uint32_t>* FindByMangledName(const std::string& mangled_name) const;
    size_t ClassCount() const { return by_name_.size(); }

private:
    std::unordered_map<std::string, std::vector<uint32_t>> by_name_;
};

struct DiskCacheConfig {
    const wchar_t* cache_dir      = nullptr;
    const wchar_t* file_prefix    = L"sigs";
    uint32_t       magic          = 0x43534745u;
    uint32_t       format_version = 3u;
};

class RvaDiskCache {
public:
    static bool Load(const DiskCacheConfig& cfg,
                     uint32_t pe_timestamp,
                     uint32_t pe_size_of_image,
                     uint32_t pe_checksum,
                     uint64_t table_hash,
                     uint32_t expected_rva_count,
                     uint32_t expected_off_count,
                     uint32_t expected_extra_bytes,
                     std::vector<uint32_t>& out_rvas,
                     std::vector<uint32_t>& out_offs,
                     uint8_t* out_extra_blob);

    static bool Save(const DiskCacheConfig& cfg,
                     uint32_t pe_timestamp,
                     uint32_t pe_size_of_image,
                     uint32_t pe_checksum,
                     uint64_t table_hash,
                     const std::vector<uint32_t>& rvas,
                     const std::vector<uint32_t>& offs,
                     const uint8_t* extra_blob,
                     uint32_t extra_bytes);
};

void ComputeBestAnchor(const uint8_t* mask, size_t len, uint8_t& out_off, uint8_t& out_len);

uint64_t Fnv1a64(const void* data, size_t len, uint64_t seed = 14695981039346656037ULL);
uint32_t Crc32(const void* data, size_t len, uint32_t seed = 0);

}
