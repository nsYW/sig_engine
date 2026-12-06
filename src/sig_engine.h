#pragma once
#include <cstddef>
#include <cstdint>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>
#include "sig_capability.h"
#include "struct_offset_extractor.h"

namespace sig_engine {

struct PeSection {
    const uint8_t* ptr             = nullptr;
    uint32_t       va              = 0;
    uint32_t       vsize           = 0;
    uint32_t       raw_size        = 0;
    uint32_t       characteristics = 0;
    char           name[9]{};
    bool           is_mapped       = true;

    uint32_t SpanSize() const {
        if (is_mapped) {
            return (vsize != 0) ? vsize : raw_size;
        }
        return (raw_size != 0 && raw_size < vsize) ? raw_size : vsize;
    }
    bool ContainsRva(uint32_t rva, size_t len = 1) const {
        if (!ptr || rva < va) return false;
        const uint32_t span = SpanSize();
        const uint32_t off = rva - va;
        return off <= span && len <= static_cast<size_t>(span - off);
    }
};

struct RuntimeFn {
    uint32_t begin_rva         = 0;
    uint32_t end_rva           = 0;
    uint32_t primary_begin_rva = 0;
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
    bool LookupPrimaryFunction(uint32_t rva,
                               uint32_t& out_primary_begin,
                               uint32_t& out_chunk_begin,
                               uint32_t& out_chunk_end) const;
    bool IsTextRva(uint32_t rva, size_t len = 1) const { return text.ContainsRva(rva, len); }
    bool IsExecRva(uint32_t rva, uint32_t len = 1u) const;
    bool IsRdataRva(uint32_t rva, size_t len = 1) const { return rdata.ContainsRva(rva, len); }
    bool IsDataRva(uint32_t rva, size_t len = 1) const { return data.ContainsRva(rva, len); }

    const uint8_t* RvaToPtr(uint32_t rva, size_t min_bytes = 1) const;
    bool ReadU32(uint32_t rva, uint32_t& out) const;
    bool ReadU64(uint32_t rva, uint64_t& out) const;
    bool ReadPtrRva(uint32_t rva, uint32_t& out_target_rva) const;

    uint32_t ResolveIatSlot(const char* dll_name_ci, const char* func_name) const;

    uint32_t FindUniqueStringRdata(const char* str, size_t len_with_nul) const;

    // Multi-hit & suffix-aware .rdata ASCII string search (critical for /GR- source-path anchors like "...\\trigger.cpp").
    // When suffix_match is true, returns the RVA of the beginning of the enclosing NUL-terminated C-string.
    std::vector<uint32_t> FindAllStringsRdata(const char* str,
                                              size_t len,
                                              bool require_nul_term = true,
                                              bool suffix_match = false,
                                              size_t max_hits = 64u) const;
    uint32_t FindUniqueStringSuffixRdata(const char* suffix, size_t suffix_len) const;

    std::vector<std::pair<uint32_t, uint32_t>> pdata_chain_index;
    uint32_t delay_import_dir_rva = 0;
    uint32_t delay_import_dir_sz  = 0;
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
                                std::vector<std::vector<uint32_t>>& out_hits,
                                size_t max_hits_per_needle = 16u);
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

struct FnRef {
    uint32_t insn_rva   = 0;
    uint32_t target_rva = 0;
    uint8_t  kind       = 0; // 1 = CALL rel32, 2 = JMP rel32, 3 = RIP-rel data/rdata
};

// Forward 1-hop enumeration of direct CALL/JMP targets and RIP-relative references inside a function.
bool EnumerateFunctionRefs(const PeView& pe,
                           uint32_t fn_begin,
                           std::vector<FnRef>& out_refs,
                           uint32_t max_bytes = 16384u);

// Returns unique function-begin RVAs that reference ALL provided .rdata/.data target RVAs.
std::vector<uint32_t> FindFunctionsReferencingAllTargets(const PeView& pe,
                                                         const std::vector<uint32_t>& target_rvas);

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

struct PeFingerprint;

struct CacheAnchorCheck {
    uint32_t rva = 0;
    uint8_t  bytes[16]{};
    uint8_t  len = 0;
};

class RvaDiskCache {
public:
    static constexpr uint32_t kFormatVersionV4 = 4u;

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

    static bool LoadWithAnchors(const DiskCacheConfig& cfg,
                                const PeFingerprint& fp,
                                const PeView& pe,
                                uint64_t table_hash,
                                uint32_t expected_rva_count,
                                uint32_t expected_off_count,
                                uint32_t expected_extra_bytes,
                                std::vector<uint32_t>& out_rvas,
                                std::vector<uint32_t>& out_offs,
                                uint8_t* out_extra_blob);

    static bool SaveWithAnchors(const DiskCacheConfig& cfg,
                                const PeFingerprint& fp,
                                uint64_t table_hash,
                                const std::vector<uint32_t>& rvas,
                                const std::vector<uint32_t>& offs,
                                const uint8_t* extra_blob,
                                uint32_t extra_bytes,
                                const std::vector<CacheAnchorCheck>& anchors);
};

void ComputeBestAnchor(const uint8_t* mask, size_t len, uint8_t& out_off, uint8_t& out_len);

uint64_t Fnv1a64(const void* data, size_t len, uint64_t seed = 14695981039346656037ULL);
uint32_t Crc32(const void* data, size_t len, uint32_t seed = 0);

// ---------------------------------------------------------------------------
// Stage A Next-Gen Self-Healing Primitives (sig_resilience.cpp)
// ---------------------------------------------------------------------------

struct Sha256Digest {
    uint8_t bytes[32]{};
    bool IsZero() const noexcept;
    void ToHexLower(char out_hex[65]) const noexcept;
    bool FromHex(const char* hex64) noexcept;
    bool operator==(const Sha256Digest& o) const noexcept;
    bool operator!=(const Sha256Digest& o) const noexcept { return !(*this == o); }
};

class Sha256Hasher {
public:
    Sha256Hasher() noexcept { Reset(); }
    void Reset() noexcept;
    void Update(const void* data, size_t len) noexcept;
    Sha256Digest Final() noexcept;
private:
    uint32_t state_[8]{};
    uint64_t total_bits_ = 0;
    uint8_t  buf_[64]{};
    size_t   buf_len_ = 0;
};

Sha256Digest Sha256(const void* data, size_t len) noexcept;
bool ComputeFileSha256(const wchar_t* file_path, Sha256Digest& out) noexcept;

struct PeFingerprint {
    uint32_t     time_date_stamp = 0;
    uint32_t     size_of_image   = 0;
    uint32_t     checksum        = 0;
    Sha256Digest header_sha256{};
    Sha256Digest pe_sha256{};
    bool         has_file_sha256 = false;
};

bool ComputePeFingerprint(const PeView& pe,
                          PeFingerprint& out,
                          bool compute_file_sha256 = false,
                          const wchar_t* optional_file_path = nullptr);

struct FnChunk {
    uint32_t begin_rva  = 0;
    uint32_t end_rva    = 0;
    bool     is_primary = false;
};

bool EnumerateAllChunks(const PeView& pe,
                        uint32_t primary_fn_begin,
                        std::vector<FnChunk>& out_chunks);

struct IatCallerHit {
    uint32_t insn_rva     = 0;
    uint32_t fn_begin     = 0;
    uint32_t thunk_rva    = 0;
    uint32_t iat_slot_rva = 0;
};

bool ResolveIatThunkCallers(const PeView& pe,
                            const char* dll_name_ci,
                            const char* func_name,
                            std::vector<IatCallerHit>& out_callers,
                            bool dedup_by_fn = true);

bool ResolveExportPrefix(const PeView& pe,
                         const char* base_name,
                         uint32_t& out_rva);

struct Imm32Hit {
    uint32_t insn_rva = 0;
    uint32_t fn_begin = 0;
    uint32_t imm32    = 0;
    uint8_t  opcode   = 0;
};

void BatchFindImm32InText(const PeView& pe,
                          const uint32_t* imms,
                          size_t count,
                          std::vector<std::vector<Imm32Hit>>& out_hits,
                          size_t max_hits_per_imm = 256u);

struct ByteAnchorPattern {
    uint32_t       id       = 0;
    const uint8_t* bytes    = nullptr;
    uint16_t       len      = 0;
    uint16_t       max_hits = 16;
};

// Single-pass 256-bucket first-byte dispatch scanner over .text that resolves exact byte
// sequences to unique primary .pdata function RVAs (replaces N separate full-.text scans).
void BatchByteAnchorScan(const PeView& pe,
                         const ByteAnchorPattern* pats,
                         size_t pat_count,
                         std::vector<std::vector<uint32_t>>& out_fn_rvas);

bool ResolveVtableSibling(const PeView& pe,
                          uint32_t anchor_fn_rva,
                          uint32_t ref_wrapper_fn_rva,
                          int32_t  rel_slot,
                          uint32_t& out_target_rva,
                          uint32_t* out_vtbl_slot_rva = nullptr);

struct VtableSiblingQuery {
    uint32_t anchor_fn_rva      = 0;
    uint32_t ref_wrapper_fn_rva = 0;
    int32_t  rel_slot           = 0;
};

struct VtableSiblingResult {
    bool     found         = false;
    uint32_t target_rva    = 0;
    uint32_t vtbl_slot_rva = 0;
};

void BatchResolveVtableSiblings(const PeView& pe,
                                const VtableSiblingQuery* queries,
                                size_t query_count,
                                std::vector<VtableSiblingResult>& out_results);

enum class PatchSafetyStatus : uint8_t {
    Ok,
    InvalidRva,
    TooShort,
    DecodeFailed,
    Offset0CallRel32,
    MidPrologueCallTear,
    NonRelocatable,
    SelfTargetInPrologue,
    InboundBranchPrimary,
    InboundBranchColdChunk
};

PatchSafetyStatus VerifySafeProloguePatchEx(const PeView& pe,
                                            uint32_t primary_fn_rva,
                                            size_t min_bytes,
                                            bool relocatable,
                                            bool live_mt_patch,
                                            size_t& out_patch_offset,
                                            size_t& out_patch_len,
                                            bool* out_has_endbr64 = nullptr);

uint64_t ComputeFnSpp64(const PeView& pe,
                        uint32_t primary_fn_begin,
                        uint32_t max_insns = 4096u);

enum class AffineBaseKind : uint8_t { Unknown = 0, ArgReg = 1, Deref1 = 2, Deref2 = 3, Global = 4 };

struct AffineVal {
    AffineBaseKind kind      = AffineBaseKind::Unknown;
    uint8_t        root_reg  = 0xFF;
    uint8_t        deref_lvl = 0;
    int32_t        off[3]{};
};

struct AffineSliceQuery {
    uint32_t fn_begin           = 0;
    uint32_t target_insn_rva    = 0;
    uint8_t  root_arg_reg       = 1;
    uint8_t  expected_derefs    = 0;
    uint8_t  expected_access_sz = 0;
    uint32_t min_offset         = 0;
    uint32_t max_offset         = 0x10000u;
    uint32_t required_align     = 1;
    uint8_t  require_write      = 2;
};

struct AffineSliceResult {
    bool    valid          = false;
    uint8_t deref_lvl      = 0;
    int32_t offsets[3]{};
    uint8_t access_size    = 0;
    bool    is_write       = false;
    uint8_t invariant_mask = 0;
};

class BoundedAffineSlicer {
public:
    static constexpr size_t kNumGprs       = 16u;
    static constexpr size_t kNumStackSlots = 32u;
    static constexpr size_t kMaxStepInsns  = 512u;
    static AffineSliceResult SliceAt(const PeView& pe, const AffineSliceQuery& q);
};

struct OverrideAnchorProbe {
    uint32_t rva = 0;
    uint8_t  bytes[16]{};
    uint8_t  len = 0;
};

struct OverrideTable {
    std::unordered_map<std::string, uint32_t> sym_overrides;
    std::unordered_map<std::string, uint32_t> off_overrides;
    std::vector<std::string>                  force_disable_subsystems;
    std::vector<OverrideAnchorProbe>          anchor_probes;
    uint64_t override_hash = 0;
    bool     matched_pe    = false;

    bool LoadFromFile(const wchar_t* json_path, const PeFingerprint& fp, const PeView* verify_pe = nullptr);
    bool ParseFromString(const char* json_text, size_t len, const PeFingerprint& fp, const PeView* verify_pe = nullptr);
    bool LookupSym(const char* name, uint32_t& out_rva) const noexcept;
    bool LookupOff(const char* name, uint32_t& out_val) const noexcept;
    bool IsSubsystemForceDisabled(const char* name) const noexcept;
    bool Empty() const noexcept { return sym_overrides.empty() && off_overrides.empty() && force_disable_subsystems.empty(); }
};

// ---------------------------------------------------------------------------
// 0-RVA Semantic Resolver Primitives
// ---------------------------------------------------------------------------

// Walks Windows x64 .pdata UNW_FLAG_CHAININFO chains to recover the primary root
// function entry RVA for shrink-wrapped MSVC functions. Returns 0 if unmapped.
uint32_t ResolveRootFunctionRva(const PeView& pe, uint32_t any_rva) noexcept;

// Finds a unique .rdata string (accepts length with or without trailing NUL),
// scans executable sections for RIP-relative LEA (0x8D) xrefs, resolves each
// hit's root function via ResolveRootFunctionRva, and returns the RVA only if
// unique. When allow_multi_in_same_fn is false, rejects if >1 LEA xref exists.
uint32_t ResolveUniqueStringFn(const PeView& pe,
                               const char* str,
                               size_t len,
                               bool allow_multi_in_same_fn = false) noexcept;

// Safe bounds-checked RIP-relative target decoder for rel32 instructions
// (e.g. E8 call, E9 jmp, FF 15 call, 48 8B 05, 80 3D, 48 8D 0D).
// Returns 0 if out-of-bounds or (when require_text is true) outside .text.
uint32_t DecodeRel32Target(const PeView& pe,
                           uint32_t insn_rva,
                           uint32_t disp_off,
                           uint32_t insn_len,
                           bool require_text = false) noexcept;

// Wraps sig_x64::AutoComputeNearLen with PE section, .pdata function-end, and
// SEH bounds checks. Returns 0 if no safe reloc-free hook prologue fits.
uint8_t ComputeSafeHookLen(const PeView& pe,
                           uint32_t rva,
                           size_t min_len = 5u,
                           size_t max_len = 24u) noexcept;

// Reusable multi-clone collector for COMDAT-unfolded template instantiations.
// Iterates primary .pdata function entries inside .text and invokes
// pred(text_ptr, fn_text_offset, text_size); writes up to max_out unique
// matching function RVAs into out_rvas and returns the number written.
template <typename Pred>
inline uint32_t CollectMatchingFunctions(const PeView& pe,
                                         Pred&& pred,
                                         uint32_t* out_rvas,
                                         uint32_t max_out) noexcept {
    if (!pe.valid || !pe.text.ptr || !out_rvas || max_out == 0u) return 0u;
    const uint8_t* const text = pe.text.ptr;
    const uint32_t text_va = pe.text.va;
    const uint32_t text_size = pe.text.SpanSize();
    if (text_size == 0u) return 0u;

    uint32_t count = 0u;
    uint32_t prev_rva = 0u;
    for (const RuntimeFn& fn : pe.pdata_fns) {
        if (fn.primary_begin_rva != 0u && fn.primary_begin_rva != fn.begin_rva) continue;
        if (fn.begin_rva < text_va) continue;
        const uint32_t off = fn.begin_rva - text_va;
        if (off >= text_size) continue;
        if (fn.begin_rva == prev_rva) continue;
        if (pred(text, off, text_size)) {
            out_rvas[count++] = fn.begin_rva;
            prev_rva = fn.begin_rva;
            if (count >= max_out) break;
        }
    }
    return count;
}

}
