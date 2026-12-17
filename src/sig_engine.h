#pragma once
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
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
        if (vsize == 0) return raw_size;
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

enum RipXrefKind : uint8_t {
    kRipXrefUnknown = 0,
    kRipXrefCall    = 1, // E8 rel32
    kRipXrefJmp     = 2, // E9 rel32
    kRipXrefJcc     = 3, // 0F 8x rel32
    kRipXrefData    = 4  // [rip + disp32]
};

static constexpr uint8_t kRipXrefFlagMap0Lea = 0x01u;

struct RipXrefEntry {
    uint32_t target_rva = 0;
    uint32_t insn_rva   = 0;
    uint32_t fn_rva     = 0; // .pdata chunk begin RVA (0 if outside .pdata)
    uint8_t  kind       = 0;
    uint8_t  opcode     = 0;
    uint8_t  flags      = 0;
    uint8_t  reserved   = 0;
};

struct Imm32RefEntry {
    uint32_t imm32    = 0;
    uint32_t insn_rva = 0;
    uint32_t fn_rva   = 0; // primary .pdata function begin RVA (0 if outside .pdata)
    uint8_t  opcode   = 0;
    uint8_t  reserved[3]{};
};

struct CallEdgeEntry {
    uint32_t caller_fn_rva = 0; // primary .pdata function begin RVA (0 if outside .pdata)
    uint32_t callee_rva    = 0;
    uint32_t insn_rva      = 0;
    uint8_t  kind          = 0; // 1 = CALL rel32, 2 = inter-fn JMP/Jcc rel32
    uint8_t  reserved[3]{};
};

struct PeCodeIndex {
    std::vector<RipXrefEntry>  rip_xrefs;  // sorted by (target_rva, insn_rva)
    std::vector<Imm32RefEntry> imm32_refs; // sorted by (imm32, insn_rva)
    std::vector<CallEdgeEntry> call_edges; // sorted by (caller_fn_rva, insn_rva)

    std::pair<const RipXrefEntry*, const RipXrefEntry*> FindRipXrefs(uint32_t target_rva) const noexcept {
        const auto lo = std::lower_bound(
            rip_xrefs.begin(), rip_xrefs.end(), target_rva,
            [](const RipXrefEntry& e, uint32_t key) noexcept { return e.target_rva < key; });
        const auto hi = std::upper_bound(
            lo, rip_xrefs.end(), target_rva,
            [](uint32_t key, const RipXrefEntry& e) noexcept { return key < e.target_rva; });
        const RipXrefEntry* base_p = rip_xrefs.data();
        return {base_p + (lo - rip_xrefs.begin()), base_p + (hi - rip_xrefs.begin())};
    }

    std::pair<const Imm32RefEntry*, const Imm32RefEntry*> FindImm32Refs(uint32_t imm32) const noexcept {
        const auto lo = std::lower_bound(
            imm32_refs.begin(), imm32_refs.end(), imm32,
            [](const Imm32RefEntry& e, uint32_t key) noexcept { return e.imm32 < key; });
        const auto hi = std::upper_bound(
            lo, imm32_refs.end(), imm32,
            [](uint32_t key, const Imm32RefEntry& e) noexcept { return key < e.imm32; });
        const Imm32RefEntry* base_p = imm32_refs.data();
        return {base_p + (lo - imm32_refs.begin()), base_p + (hi - imm32_refs.begin())};
    }

    std::pair<const CallEdgeEntry*, const CallEdgeEntry*> FindCallEdges(uint32_t caller_fn_rva) const noexcept {
        const auto lo = std::lower_bound(
            call_edges.begin(), call_edges.end(), caller_fn_rva,
            [](const CallEdgeEntry& e, uint32_t key) noexcept { return e.caller_fn_rva < key; });
        const auto hi = std::upper_bound(
            lo, call_edges.end(), caller_fn_rva,
            [](uint32_t key, const CallEdgeEntry& e) noexcept { return key < e.caller_fn_rva; });
        const CallEdgeEntry* base_p = call_edges.data();
        return {base_p + (lo - call_edges.begin()), base_p + (hi - call_edges.begin())};
    }
};

struct CallGraphCSR {
    static constexpr uint32_t kInvalidIdx = 0xFFFFFFFFu;

    std::vector<uint32_t> fn_rvas;           // sorted unique function entry RVAs
    std::vector<uint32_t> fwd_row_off;
    std::vector<uint32_t> fwd_callee_idx;
    std::vector<uint32_t> fwd_call_insn_rva;
    std::vector<uint32_t> rev_row_off;
    std::vector<uint32_t> rev_caller_idx;

    void Clear() noexcept {
        fn_rvas.clear();
        fwd_row_off.clear();
        fwd_callee_idx.clear();
        fwd_call_insn_rva.clear();
        rev_row_off.clear();
        rev_caller_idx.clear();
    }

    uint32_t NumFunctions() const noexcept {
        return static_cast<uint32_t>(fn_rvas.size());
    }

    size_t NumEdges() const noexcept {
        return fwd_callee_idx.size();
    }

    uint32_t FindFnIdx(uint32_t rva) const noexcept {
        const auto it = std::lower_bound(fn_rvas.begin(), fn_rvas.end(), rva);
        if (it == fn_rvas.end() || *it != rva) return kInvalidIdx;
        return static_cast<uint32_t>(it - fn_rvas.begin());
    }

    std::pair<const uint32_t*, const uint32_t*> Callees(uint32_t fn_idx) const noexcept {
        if (fn_idx >= fn_rvas.size() || static_cast<size_t>(fn_idx) + 1u >= fwd_row_off.size()) {
            return {nullptr, nullptr};
        }
        const uint32_t b = fwd_row_off[fn_idx];
        const uint32_t e = fwd_row_off[static_cast<size_t>(fn_idx) + 1u];
        const uint32_t* p = fwd_callee_idx.data();
        return {p + b, p + e};
    }

    std::pair<const uint32_t*, const uint32_t*> CalleeInsnRvas(uint32_t fn_idx) const noexcept {
        if (fn_idx >= fn_rvas.size() || static_cast<size_t>(fn_idx) + 1u >= fwd_row_off.size()) {
            return {nullptr, nullptr};
        }
        const uint32_t b = fwd_row_off[fn_idx];
        const uint32_t e = fwd_row_off[static_cast<size_t>(fn_idx) + 1u];
        const uint32_t* p = fwd_call_insn_rva.data();
        return {p + b, p + e};
    }

    std::pair<const uint32_t*, const uint32_t*> Callers(uint32_t fn_idx) const noexcept {
        if (fn_idx >= fn_rvas.size() || static_cast<size_t>(fn_idx) + 1u >= rev_row_off.size()) {
            return {nullptr, nullptr};
        }
        const uint32_t b = rev_row_off[fn_idx];
        const uint32_t e = rev_row_off[static_cast<size_t>(fn_idx) + 1u];
        const uint32_t* p = rev_caller_idx.data();
        return {p + b, p + e};
    }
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

    // When suffix_match is true, returns the RVA of the enclosing NUL-terminated string start.
    std::vector<uint32_t> FindAllStringsRdata(const char* str,
                                              size_t len,
                                              bool require_nul_term = true,
                                              bool suffix_match = false,
                                              size_t max_hits = 64u) const;
    uint32_t FindUniqueStringSuffixRdata(const char* suffix, size_t suffix_len) const;

    std::vector<std::pair<uint32_t, uint32_t>> pdata_chain_index;
    uint32_t delay_import_dir_rva = 0;
    uint32_t delay_import_dir_sz  = 0;

    std::shared_ptr<const PeCodeIndex> code_index;
};

bool BuildUnifiedCodeIndex(PeView& pe, bool allow_parallel = true);

// Requires pe.code_index populated via BuildUnifiedCodeIndex.
bool BuildCallGraphCsr(const PeView& pe, CallGraphCSR& out);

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

enum class AutoWildcardScanMode : uint8_t {
    TextExactRva       = 0,
    PrimaryFnRva       = 1,
    EntryFirstThenText = 2,
};

struct AutoWildcardMask {
    std::vector<uint8_t> mask;
    uint32_t             fixed_bytes  = 0u;
    uint32_t             total_bytes  = 0u;
    uint32_t             masked_insns = 0u;
    bool                 usable       = false;
};

AutoWildcardMask BuildAutoWildcardMask(const uint8_t* pat,
                                       size_t len,
                                       uint32_t min_fixed_bytes = 8u,
                                       const uint8_t* existing_mask = nullptr) noexcept;

uint32_t FindUniqueAutoWildcard(const PeView& pe,
                                const uint8_t* pat,
                                size_t len,
                                const uint8_t* existing_mask = nullptr,
                                bool* out_used_fallback = nullptr,
                                AutoWildcardScanMode mode = AutoWildcardScanMode::TextExactRva,
                                uint32_t min_fixed_bytes = 8u) noexcept;

struct AutoWildcardBatchItem {
    const uint8_t* pat           = nullptr;
    const uint8_t* existing_mask = nullptr;
    size_t         len           = 0u;
    uint32_t       hit_rva       = 0u;
    uint32_t       hit_count     = 0u;
    bool           used_fallback = false;
};

size_t BatchResolveAutoWildcardMisses(const PeView& pe,
                                      AutoWildcardBatchItem* items,
                                      size_t count,
                                      AutoWildcardScanMode mode = AutoWildcardScanMode::TextExactRva,
                                      uint32_t min_fixed_bytes = 8u) noexcept;

size_t BatchResolveExactThenAutoWildcard(const PeView& pe,
                                         AutoWildcardBatchItem* items,
                                         size_t count,
                                         AutoWildcardScanMode mode = AutoWildcardScanMode::TextExactRva,
                                         uint32_t min_fixed_bytes = 8u) noexcept;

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

bool EnumerateFunctionRefs(const PeView& pe,
                           uint32_t fn_begin,
                           std::vector<FnRef>& out_refs,
                           uint32_t max_bytes = 16384u);

std::vector<uint32_t> FindFunctionsReferencingAllTargets(const PeView& pe,
                                                         const std::vector<uint32_t>& target_rvas);

class RttiIndex {
public:
    bool Build(const PeView& pe);
    const std::vector<uint32_t>* FindByMangledName(const std::string& mangled_name) const;
    size_t ClassCount() const { return by_name_.size(); }
    const std::unordered_map<std::string, std::vector<uint32_t>>& Entries() const noexcept { return by_name_; }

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
    uint32_t       stride    = 0;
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
    uint32_t expected_stride    = 0; // 0 = wildcard (accepts non-SIB and SIB); non-zero requires exact stride
};

struct AffineSliceResult {
    bool     valid          = false;
    uint8_t  deref_lvl      = 0;
    int32_t  offsets[3]{};
    uint8_t  access_size    = 0;
    bool     is_write       = false;
    uint8_t  invariant_mask = 0;
    bool     has_sib_stride = false;
    uint32_t stride         = 0;
    int32_t  sib_disp       = 0;
};

class BoundedAffineSlicer {
public:
    static constexpr size_t kNumGprs       = 16u;
    static constexpr size_t kNumStackSlots = 32u;
    static constexpr size_t kMaxStepInsns  = 512u;
    static AffineSliceResult SliceAt(const PeView& pe, const AffineSliceQuery& q);
};

struct SwitchCaseEntry {
    int64_t  case_value = 0;
    uint32_t target_rva = 0;
};

// Recovers MSVC x64 jump tables and cmp/je switch trees into sorted {case_value, target_rva} pairs.
bool RecoverSwitchTree(const PeView& pe,
                       uint32_t fn_rva,
                       std::vector<SwitchCaseEntry>& out_cases);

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

bool LoadOverrideTableFromSearchDirs(const PeView& pe,
                                     const wchar_t* filename,
                                     const wchar_t* cache_dir,
                                     const void* addr_in_dll,
                                     bool cache_dir_first,
                                     OverrideTable& out_table,
                                     const wchar_t* optional_pe_file_path = nullptr,
                                     std::wstring* out_loaded_path = nullptr) noexcept;

// Walks .pdata UNW_FLAG_CHAININFO chains to recover the primary root entry RVA (0 if unmapped).
uint32_t ResolveRootFunctionRva(const PeView& pe, uint32_t any_rva) noexcept;

// Resolves the unique root function referencing .rdata string `str` via RIP-relative LEA (0x8D).
// When allow_multi_in_same_fn is false, rejects if >1 LEA xref exists.
uint32_t ResolveUniqueStringFn(const PeView& pe,
                               const char* str,
                               size_t len,
                               bool allow_multi_in_same_fn = false) noexcept;

// Bounds-checked RIP-relative target decoder; returns 0 if out-of-bounds or outside .text (when require_text).
uint32_t DecodeRel32Target(const PeView& pe,
                           uint32_t insn_rva,
                           uint32_t disp_off,
                           uint32_t insn_len,
                           bool require_text = false) noexcept;

// Returns safe reloc-free hook prologue length within PE/.pdata/SEH bounds, or 0 if unsafe.
uint8_t ComputeSafeHookLen(const PeView& pe,
                           uint32_t rva,
                           size_t min_len = 5u,
                           size_t max_len = 24u) noexcept;

// Writes up to max_out unique primary .pdata function RVAs matching pred(text, fn_off, text_size).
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

// Header-only live PE64 .pdata index (zero <windows.h> dependency).
struct RuntimePdataIndex {
    struct Range {
        uint32_t begin = 0u;
        uint32_t end   = 0u;
    };

    uintptr_t          module_base    = 0u;
    uint32_t           size_of_image  = 0u;
    uint32_t           text_start_rva = 0u;
    uint32_t           text_end_rva   = 0u;
    std::vector<Range> ranges;

    void Clear() noexcept {
        module_base    = 0u;
        size_of_image  = 0u;
        text_start_rva = 0u;
        text_end_rva   = 0u;
        ranges.clear();
    }

    bool Init(uintptr_t base, size_t max_buf_bytes = 0u) noexcept {
        Clear();
        if (!base) return false;
        if (max_buf_bytes != 0u && max_buf_bytes < 0x40u) return false;

        const auto* bytes = reinterpret_cast<const uint8_t*>(base);
        uint16_t e_magic = 0u;
        int32_t  e_lfanew = 0;
        std::memcpy(&e_magic, bytes + 0x00u, sizeof(e_magic));
        std::memcpy(&e_lfanew, bytes + 0x3Cu, sizeof(e_lfanew));
        if (e_magic != 0x5A4Du || e_lfanew < 0x40 || e_lfanew > 0x10000) {
            return false;
        }

        const uint32_t nt_off = static_cast<uint32_t>(e_lfanew);
        if (max_buf_bytes != 0u && static_cast<size_t>(nt_off) + 0xA8u > max_buf_bytes) {
            return false;
        }
        const uint8_t* nt = bytes + nt_off;
        uint32_t pe_sig = 0u;
        uint16_t num_sec = 0u;
        uint16_t opt_sz = 0u;
        uint16_t opt_magic = 0u;
        std::memcpy(&pe_sig, nt + 0x00u, sizeof(pe_sig));
        std::memcpy(&num_sec, nt + 0x06u, sizeof(num_sec));
        std::memcpy(&opt_sz, nt + 0x14u, sizeof(opt_sz));
        std::memcpy(&opt_magic, nt + 0x18u, sizeof(opt_magic));
        if (pe_sig != 0x00004550u || opt_magic != 0x020Bu || opt_sz < 0x90u) {
            return false;
        }

        uint32_t img_sz = 0u;
        uint32_t num_dirs = 0u;
        std::memcpy(&img_sz, nt + 0x50u, sizeof(img_sz));
        std::memcpy(&num_dirs, nt + 0x84u, sizeof(num_dirs));
        if (img_sz < 0x1000u) return false;
        if (max_buf_bytes != 0u && static_cast<size_t>(img_sz) > max_buf_bytes) return false;
        const uint32_t sec_off = nt_off + 0x18u + static_cast<uint32_t>(opt_sz);
        if (sec_off > img_sz) return false;

        module_base   = base;
        size_of_image = img_sz;

        const uint32_t max_secs = (img_sz - sec_off) / 40u;
        const uint32_t sec_cnt  = (static_cast<uint32_t>(num_sec) < max_secs)
                                      ? static_cast<uint32_t>(num_sec)
                                      : max_secs;
        for (uint32_t i = 0u; i < sec_cnt; ++i) {
            const uint8_t* s = bytes + sec_off + i * 40u;
            if (std::memcmp(s, ".text", 5u) == 0 && (s[5] == '\0' || s[5] == '.')) {
                uint32_t vsize = 0u;
                uint32_t va = 0u;
                uint32_t raw_sz = 0u;
                std::memcpy(&vsize, s + 0x08u, sizeof(vsize));
                std::memcpy(&va, s + 0x0Cu, sizeof(va));
                std::memcpy(&raw_sz, s + 0x10u, sizeof(raw_sz));
                const uint32_t span = (vsize != 0u) ? vsize : raw_sz;
                if (va < img_sz && span <= img_sz - va) {
                    text_start_rva = va;
                    text_end_rva   = va + span;
                }
                break;
            }
        }

        if (num_dirs <= 3u) {
            Clear();
            return false;
        }
        uint32_t exc_rva = 0u;
        uint32_t exc_sz = 0u;
        std::memcpy(&exc_rva, nt + 0xA0u, sizeof(exc_rva));
        std::memcpy(&exc_sz, nt + 0xA4u, sizeof(exc_sz));
        if (exc_rva == 0u || exc_sz < 12u || exc_rva >= img_sz || exc_sz > img_sz - exc_rva) {
            Clear();
            return false;
        }

        const uint8_t* const rt = bytes + exc_rva;
        const size_t cnt = static_cast<size_t>(exc_sz / 12u);
        if (cnt == 0u || cnt > 4u * 1024u * 1024u) {
            Clear();
            return false;
        }
        try {
            ranges.reserve(cnt);
            uint32_t prev_b = 0u;
            uint32_t prev_e = 0u;
            bool sorted = true;
            for (size_t i = 0u; i < cnt; ++i) {
                uint32_t b = 0u;
                uint32_t e = 0u;
                std::memcpy(&b, rt + i * 12u + 0u, sizeof(b));
                std::memcpy(&e, rt + i * 12u + 4u, sizeof(e));
                if (b != 0u && e > b && e <= img_sz) {
                    if (b < prev_b || (b == prev_b && e < prev_e)) sorted = false;
                    prev_b = b;
                    prev_e = e;
                    ranges.push_back(Range{b, e});
                }
            }
            if (!sorted) {
                std::sort(ranges.begin(), ranges.end(), [](const Range& a, const Range& b) noexcept {
                    return (a.begin < b.begin) || (a.begin == b.begin && a.end < b.end);
                });
            }
        } catch (...) {
            Clear();
            return false;
        }
        if (ranges.empty()) {
            Clear();
            return false;
        }
        return true;
    }

    bool LookupRange(uint32_t rva, uint32_t& out_begin, uint32_t& out_end) const noexcept {
        if (ranges.empty()) return false;
        size_t lo = 0u;
        size_t hi = ranges.size();
        while (lo < hi) {
            const size_t mid = lo + ((hi - lo) >> 1u);
            if (ranges[mid].begin <= rva) {
                lo = mid + 1u;
            } else {
                hi = mid;
            }
        }
        if (lo == 0u) return false;
        const Range& r = ranges[lo - 1u];
        if (rva >= r.begin && rva < r.end) {
            out_begin = r.begin;
            out_end   = r.end;
            return true;
        }
        return false;
    }

    [[nodiscard]] bool IsInText(uint32_t rva) const noexcept {
        return rva >= text_start_rva && rva < text_end_rva;
    }

    [[nodiscard]] bool Empty() const noexcept { return ranges.empty(); }
    [[nodiscard]] size_t Size() const noexcept { return ranges.size(); }
};

} // namespace sig_engine

#include "raw_aob_cache.h"
