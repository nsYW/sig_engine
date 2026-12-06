#pragma once
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace sig_engine {

enum class FieldExtractKind : uint8_t {
    Disp8Or32   = 0,
    ImulStride  = 1,
    BitTestMask = 2,
};

enum class ExtractStatus : uint8_t {
    NotFound  = 0,
    Unique    = 1,
    Ambiguous = 2,
};

struct StructFieldAnchor {
    uint8_t          pat[16]{};
    uint8_t          mask[16]{};
    uint8_t          len            = 0;
    uint8_t          imm_pos        = 0;
    uint8_t          imm_size       = 4;
    uint8_t          aux_pos        = 0;
    uint8_t          aux_size       = 0;
    FieldExtractKind kind           = FieldExtractKind::Disp8Or32;
    uint16_t         max_scan_bytes = 2048;
};

struct StructFieldSpec {
    static constexpr size_t kMaxAnchors = 4u;

    const char*       name         = "";
    uint32_t          min_valid    = 0;
    uint32_t          max_valid    = 0x20000u;
    bool              required     = true;
    uint8_t           anchor_count = 0;
    uint8_t           min_agreed   = 0; // 0 => auto: 2 when anchor_count >= 2, else 1
    StructFieldAnchor anchors[kMaxAnchors]{};
};

struct StructLayoutAudit {
    uint32_t total               = 0;
    uint32_t resolved            = 0;
    uint32_t required_missing    = 0;
    uint32_t consensus_conflicts = 0;
    bool     all_required_ok     = false;
};

inline bool ReadUnsignedImm(const uint8_t* p, uint8_t sz, uint32_t& out) noexcept {
    if (!p) return false;
    if (sz == 1u) {
        out = static_cast<uint32_t>(p[0]);
        return true;
    }
    if (sz == 2u) {
        uint16_t v = 0;
        std::memcpy(&v, p, sizeof(v));
        out = static_cast<uint32_t>(v);
        return true;
    }
    if (sz == 4u) {
        uint32_t v = 0;
        std::memcpy(&v, p, sizeof(v));
        out = v;
        return true;
    }
    return false;
}

// x64 disp8/disp32 and imul imm8/imm32 are sign-extended; reject negative offsets.
inline bool ReadSignedNonNegativeImm(const uint8_t* p, uint8_t sz, uint32_t& out) noexcept {
    if (!p) return false;
    if (sz == 1u) {
        int8_t v = 0;
        std::memcpy(&v, p, sizeof(v));
        if (v < 0) return false;
        out = static_cast<uint32_t>(v);
        return true;
    }
    if (sz == 2u) {
        int16_t v = 0;
        std::memcpy(&v, p, sizeof(v));
        if (v < 0) return false;
        out = static_cast<uint32_t>(v);
        return true;
    }
    if (sz == 4u) {
        int32_t v = 0;
        std::memcpy(&v, p, sizeof(v));
        if (v < 0) return false;
        out = static_cast<uint32_t>(v);
        return true;
    }
    return false;
}

inline ExtractStatus ExtractFieldStatusFromBytes(const uint8_t* fn_bytes,
                                                 size_t fn_len,
                                                 const StructFieldAnchor& anchor,
                                                 uint32_t& out_offset,
                                                 uint32_t* out_aux = nullptr) noexcept {
    out_offset = 0;
    if (out_aux) *out_aux = 0;
    if (!fn_bytes || anchor.len == 0 || anchor.len > 16u) return ExtractStatus::NotFound;
    if (anchor.imm_size != 1u && anchor.imm_size != 2u && anchor.imm_size != 4u) return ExtractStatus::NotFound;
    if (static_cast<size_t>(anchor.imm_pos) + anchor.imm_size > anchor.len) return ExtractStatus::NotFound;
    if (anchor.aux_size != 0u) {
        if (anchor.aux_size != 1u && anchor.aux_size != 2u && anchor.aux_size != 4u) return ExtractStatus::NotFound;
        if (static_cast<size_t>(anchor.aux_pos) + anchor.aux_size > anchor.len) return ExtractStatus::NotFound;
    }

    const size_t cap = anchor.max_scan_bytes ? static_cast<size_t>(anchor.max_scan_bytes) : 2048u;
    const size_t scan_limit = (cap < fn_len) ? cap : fn_len;
    if (scan_limit < anchor.len) return ExtractStatus::NotFound;

    bool     found     = false;
    uint32_t first_val = 0;
    uint32_t first_aux = 0;
    const size_t last = scan_limit - anchor.len;

    for (size_t i = 0; i <= last; ++i) {
        bool match = true;
        for (size_t j = 0; j < anchor.len; ++j) {
            if ((fn_bytes[i + j] & anchor.mask[j]) != (anchor.pat[j] & anchor.mask[j])) {
                match = false;
                break;
            }
        }
        if (!match) continue;

        uint32_t val = 0;
        if (!ReadSignedNonNegativeImm(fn_bytes + i + anchor.imm_pos, anchor.imm_size, val)) {
            continue;
        }
        uint32_t aux = 0;
        if (anchor.aux_size != 0u) {
            if (!ReadUnsignedImm(fn_bytes + i + anchor.aux_pos, anchor.aux_size, aux)) {
                return ExtractStatus::NotFound;
            }
        }

        if (!found) {
            found = true;
            first_val = val;
            first_aux = aux;
        } else if (val != first_val || (anchor.aux_size != 0u && aux != first_aux)) {
            return ExtractStatus::Ambiguous;
        }
    }

    if (!found) return ExtractStatus::NotFound;
    out_offset = first_val;
    if (out_aux) *out_aux = first_aux;
    return ExtractStatus::Unique;
}

inline bool ExtractFieldFromBytes(const uint8_t* fn_bytes,
                                  size_t fn_len,
                                  const StructFieldAnchor& anchor,
                                  uint32_t& out_offset,
                                  uint32_t* out_aux = nullptr) noexcept {
    return ExtractFieldStatusFromBytes(fn_bytes, fn_len, anchor, out_offset, out_aux) == ExtractStatus::Unique;
}

inline bool ResolveStructFieldConsensusFromBuffers(const StructFieldSpec& spec,
                                                   const uint8_t* const* fn_ptrs,
                                                   const size_t* fn_lens,
                                                   uint32_t& out_offset,
                                                   bool* out_conflict = nullptr,
                                                   uint32_t* out_aux = nullptr) noexcept {
    out_offset = 0;
    if (out_conflict) *out_conflict = false;
    if (out_aux) *out_aux = 0;
    if (!fn_ptrs || !fn_lens || spec.anchor_count == 0 || spec.anchor_count > StructFieldSpec::kMaxAnchors) {
        return false;
    }

    const uint8_t quorum = (spec.min_agreed > 0u)
        ? ((spec.min_agreed <= spec.anchor_count) ? spec.min_agreed : spec.anchor_count)
        : ((spec.anchor_count >= 2u) ? 2u : 1u);

    bool     have_val = false;
    bool     have_aux = false;
    uint32_t agreed   = 0;
    uint32_t aux_val  = 0;
    uint8_t  agree_n  = 0;

    for (uint8_t i = 0; i < spec.anchor_count; ++i) {
        if (!fn_ptrs[i] || fn_lens[i] == 0) continue;
        uint32_t v = 0;
        uint32_t a = 0;
        const bool has_aux = (spec.anchors[i].aux_size != 0u);
        const ExtractStatus st = ExtractFieldStatusFromBytes(
            fn_ptrs[i], fn_lens[i], spec.anchors[i], v, has_aux ? &a : nullptr);
        if (st == ExtractStatus::Ambiguous) {
            if (out_conflict) *out_conflict = true;
            return false;
        }
        if (st != ExtractStatus::Unique) continue;

        if (v < spec.min_valid || v > spec.max_valid) {
            if (out_conflict) *out_conflict = true;
            return false;
        }
        if (!have_val) {
            have_val = true;
            agreed   = v;
        } else if (v != agreed) {
            if (out_conflict) *out_conflict = true;
            return false;
        }
        if (has_aux) {
            if (!have_aux) {
                have_aux = true;
                aux_val  = a;
            } else if (a != aux_val) {
                if (out_conflict) *out_conflict = true;
                return false;
            }
        }
        ++agree_n;
    }

    if (!have_val || agree_n < quorum) return false;
    out_offset = agreed;
    if (out_aux) *out_aux = aux_val;
    return true;
}

template <typename PeViewT>
inline bool ResolveStructFieldConsensusFromPe(const PeViewT& pe,
                                              const StructFieldSpec& spec,
                                              const uint32_t* fn_rvas,
                                              uint32_t& out_offset,
                                              bool* out_conflict = nullptr,
                                              uint32_t* out_aux = nullptr) noexcept {
    if (!fn_rvas || spec.anchor_count == 0 || spec.anchor_count > StructFieldSpec::kMaxAnchors) {
        out_offset = 0;
        if (out_conflict) *out_conflict = false;
        if (out_aux) *out_aux = 0;
        return false;
    }
    const uint8_t* fn_ptrs[StructFieldSpec::kMaxAnchors]{};
    size_t         fn_lens[StructFieldSpec::kMaxAnchors]{};
    for (uint8_t i = 0; i < spec.anchor_count; ++i) {
        const uint32_t rva = fn_rvas[i];
        if (rva == 0u) continue;
        const size_t cap = spec.anchors[i].max_scan_bytes
            ? static_cast<size_t>(spec.anchors[i].max_scan_bytes)
            : 2048u;
        uint32_t fn_begin = 0u, fn_end = 0u;
        size_t len = cap;
        if (pe.LookupFunction(rva, fn_begin, fn_end) && fn_end > rva) {
            const size_t avail = static_cast<size_t>(fn_end - rva);
            if (avail < len) len = avail;
        } else if (pe.text.ContainsRva(rva, 1u)) {
            const size_t sec_avail = static_cast<size_t>(pe.text.SpanSize() - (rva - pe.text.va));
            if (sec_avail < len) len = sec_avail;
        } else {
            continue;
        }
        if (len < spec.anchors[i].len) continue;
        const uint8_t* ptr = pe.RvaToPtr(rva, len);
        if (ptr) {
            fn_ptrs[i] = ptr;
            fn_lens[i] = len;
        }
    }
    return ResolveStructFieldConsensusFromBuffers(spec, fn_ptrs, fn_lens, out_offset, out_conflict, out_aux);
}

inline StructLayoutAudit AuditStructLayout(const StructFieldSpec* specs,
                                           const bool* resolved_flags,
                                           const bool* conflict_flags,
                                           size_t count) noexcept {
    StructLayoutAudit a{};
    a.total = static_cast<uint32_t>(count);
    if (count == 0 || !specs || !resolved_flags) {
        a.all_required_ok = false;
        return a;
    }
    a.all_required_ok = true;
    for (size_t i = 0; i < count; ++i) {
        const bool ok = resolved_flags[i];
        const bool cf = conflict_flags && conflict_flags[i];
        if (cf) ++a.consensus_conflicts;
        if (ok && !cf) {
            ++a.resolved;
        } else if (specs[i].required) {
            ++a.required_missing;
            a.all_required_ok = false;
        }
    }
    return a;
}

}
