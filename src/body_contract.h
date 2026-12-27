#pragma once
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <type_traits>
#include "sig_engine.h"
#include "x64_len_dec.h"

namespace sig_engine {

struct BodyContractDigest {
    uint64_t body_hash    = 0;
    uint64_t disp_hash    = 0;
    uint32_t bytes_hashed = 0;
    uint32_t insn_count   = 0;
    uint32_t disp_count   = 0;
};

struct BodyContractEntry {
    const char* name;
    uint16_t    max_bytes;
    uint64_t    disp_hash_1;
    uint64_t    disp_hash_2;
    uint64_t    body_hash_1;
    uint64_t    body_hash_2;
};

using BodyContract = BodyContractEntry;

enum class BodyContractMode : uint8_t {
    kDisabled       = 0,
    kStructDispSafe = 1,
    kStrictBody     = 2
};

namespace detail {

inline uint64_t Fnv1aMixByte(uint64_t h, uint8_t b) noexcept {
    h ^= static_cast<uint64_t>(b);
    h *= 1099511628211ULL;
    return h;
}

inline uint64_t Fnv1aMixU32(uint64_t h, uint32_t v) noexcept {
    h = Fnv1aMixByte(h, static_cast<uint8_t>(v & 0xFFu));
    h = Fnv1aMixByte(h, static_cast<uint8_t>((v >> 8) & 0xFFu));
    h = Fnv1aMixByte(h, static_cast<uint8_t>((v >> 16) & 0xFFu));
    h = Fnv1aMixByte(h, static_cast<uint8_t>((v >> 24) & 0xFFu));
    return h;
}

inline uint64_t FinalizeSplitMix64(uint64_t x) noexcept {
    x ^= x >> 30;
    x *= 0xBF58476D1CE4E5B9ULL;
    x ^= x >> 27;
    x *= 0x94D049BB133111EBULL;
    x ^= x >> 31;
    return x ? x : 1ULL;
}

inline bool PrologueUsesRbpFrame(const uint8_t* code, size_t len) noexcept {
    const size_t lim = (len < 48u) ? len : 48u;
    size_t pos = 0u;
    while (pos < lim) {
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(code + pos, lim - pos);
        if (ins.len == 0u || pos + ins.len > lim) break;
        const uint8_t* p = code + pos;
        if (ins.len == 3u && p[0] == 0x48u &&
            ((p[1] == 0x8Bu && p[2] == 0xECu) || (p[1] == 0x89u && p[2] == 0xE5u))) {
            return true;
        }
        if (ins.len >= 5u && p[0] == 0x48u && p[1] == 0x8Du &&
            (p[2] == 0x6Cu || p[2] == 0xACu) && p[3] == 0x24u) {
            return true;
        }
        pos += ins.len;
    }
    return false;
}

inline size_t MatchMultiByteNopLen(const uint8_t* p, size_t max_len) noexcept {
    if (!p || max_len == 0u) return 0u;
    if (p[0] == 0x90u || p[0] == 0xCCu) return 1u;
    size_t pref = 0u;
    while (pref < max_len && pref < 11u && p[pref] == 0x66u) {
        ++pref;
    }
    if (pref > 0u && pref < max_len && p[pref] == 0x90u) {
        return pref + 1u;
    }
    if (pref + 2u < max_len && p[pref] == 0x0Fu && p[pref + 1u] == 0x1Fu) {
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(p, max_len);
        if (ins.len >= pref + 3u && ins.len <= max_len) {
            return ins.len;
        }
    }
    return 0u;
}

inline bool IsAllInterFuncPadding(const uint8_t* p, size_t len) noexcept {
    if (!p || len == 0u) return false;
    size_t pos = 0u;
    while (pos < len) {
        const size_t n = MatchMultiByteNopLen(p + pos, len - pos);
        if (n == 0u) return false;
        pos += n;
    }
    return true;
}

inline uint32_t ResolveFullFunctionSpan(const PeView& pe, uint32_t fn_rva, uint32_t max_bytes) noexcept {
    if (!pe.valid || !pe.IsTextRva(fn_rva, 1u)) return 0u;
    uint32_t b = 0u, e = 0u;
    uint32_t span = 0u;
    if (pe.LookupFunction(fn_rva, b, e) && b == fn_rva && e > fn_rva) {
        uint32_t end_rva = e;
        // Merge UNW_FLAG_CHAININFO (including small Clang alignment pad <= 16B) and MSVC shrink-wrapped .pdata chunks.
        const auto& fns = pe.pdata_fns;
        auto it = std::lower_bound(
            fns.begin(), fns.end(), fn_rva,
            [](const RuntimeFn& r, uint32_t key) noexcept { return r.begin_rva < key; });
        while (it != fns.end()) {
            bool is_same_primary =
                (it->begin_rva == fn_rva ||
                 (it->primary_begin_rva == fn_rva && it->begin_rva <= end_rva));
            if (!is_same_primary && it->primary_begin_rva == fn_rva &&
                it->begin_rva > end_rva && (it->begin_rva - end_rva) <= 16u) {
                const uint32_t gap = it->begin_rva - end_rva;
                const uint8_t* gap_ptr = pe.RvaToPtr(end_rva, gap);
                if (gap_ptr && IsAllInterFuncPadding(gap_ptr, gap)) {
                    is_same_primary = true;
                }
            }
            bool is_contiguous_split = false;
            if (!is_same_primary && it->begin_rva == end_rva && end_rva > fn_rva) {
                const uint8_t* prev_b = pe.RvaToPtr(end_rva - 1u, 1u);
                const uint8_t* cur_b  = pe.RvaToPtr(it->begin_rva, 1u);
                if (prev_b && cur_b && *prev_b != 0xCCu && *cur_b != 0xCCu) {
                    const bool clean_aligned_ret = (*prev_b == 0xC3u) && ((it->begin_rva & 0xFu) == 0u);
                    if (!clean_aligned_ret) {
                        is_contiguous_split = true;
                    }
                }
            }
            if (is_same_primary || is_contiguous_split) {
                if (it->end_rva > end_rva) end_rva = it->end_rva;
                ++it;
            } else if (it->begin_rva > end_rva) {
                break;
            } else {
                ++it;
            }
        }
        span = end_rva - fn_rva;
    } else {
        const uint32_t text_end = pe.text.va + pe.text.SpanSize();
        span = (text_end > fn_rva) ? (text_end - fn_rva) : 0u;
        if (span > 0x400u) span = 0x400u;
    }
    if (max_bytes != 0u && span > max_bytes) span = max_bytes;
    if (span > 0x2000u) span = 0x2000u;
    const uint32_t text_end = pe.text.va + pe.text.SpanSize();
    if (fn_rva + span > text_end) span = (text_end > fn_rva) ? (text_end - fn_rva) : 0u;
    return span;
}

struct FunctionSpanChunk {
    uint32_t begin_rva = 0u;
    uint32_t end_rva   = 0u;
};

// Collects primary + non-contiguous UNW_FLAG_CHAININFO cold chunks (Clang/LLVM cold splitting).
inline size_t CollectFunctionChainedSpans(const PeView& pe,
                                          uint32_t fn_rva,
                                          FunctionSpanChunk* out_chunks,
                                          size_t max_chunks) noexcept {
    if (!pe.valid || !out_chunks || max_chunks == 0u || !pe.IsTextRva(fn_rva, 1u)) return 0u;
    uint32_t b = 0u, e = 0u;
    if (!pe.LookupFunction(fn_rva, b, e) || b != fn_rva || e <= fn_rva) {
        const uint32_t span = ResolveFullFunctionSpan(pe, fn_rva, 0u);
        if (span == 0u) return 0u;
        out_chunks[0] = { fn_rva, fn_rva + span };
        return 1u;
    }
    size_t n = 0u;
    for (const auto& rf : pe.pdata_fns) {
        if (rf.begin_rva == fn_rva || rf.primary_begin_rva == fn_rva) {
            if (rf.end_rva <= rf.begin_rva) continue;
            if (n > 0u && rf.begin_rva <= out_chunks[n - 1u].end_rva) {
                if (rf.end_rva > out_chunks[n - 1u].end_rva) {
                    out_chunks[n - 1u].end_rva = rf.end_rva;
                }
                continue;
            }
            if (n < max_chunks) {
                out_chunks[n++] = { rf.begin_rva, rf.end_rva };
            }
        }
    }
    return n;
}

}

inline BodyContractDigest ComputeNormalizedBodyContract(const uint8_t* code,
                                                        size_t len,
                                                        uint32_t fn_rva = 0u) noexcept {
    BodyContractDigest out{};
    if (!code || len == 0u) return out;

    const bool rbp_is_frame = detail::PrologueUsesRbpFrame(code, len);
    uint64_t bh = 14695981039346656037ULL;
    uint64_t dh = 14695981039346656037ULL;

    size_t effective_len = len;
    size_t pos = 0u;
    while (pos < effective_len) {
        if (pos >= 8u && pos + 3u < effective_len &&
            ((code[pos] == 0xCCu && code[pos + 1u] == 0xCCu &&
              code[pos + 2u] == 0xCCu && code[pos + 3u] == 0xCCu) ||
             (code[pos] == 0x90u && code[pos + 1u] == 0x90u &&
              code[pos + 2u] == 0x90u && code[pos + 3u] == 0x90u &&
              detail::IsAllInterFuncPadding(code + pos, effective_len - pos)))) {
            break;
        }
        if (pos >= 8u && (code[pos] == 0x66u || code[pos] == 0x0Fu) &&
            detail::MatchMultiByteNopLen(code + pos, effective_len - pos) >= 3u &&
            detail::IsAllInterFuncPadding(code + pos, effective_len - pos)) {
            break;
        }
        sig_x64::InsnInfo ins = sig_x64::DecodeInsn(code + pos, effective_len - pos);
        if (ins.len == 0u && pos + 2u <= effective_len &&
            code[pos] == 0x0Fu && code[pos + 1u] == 0x0Bu) {
            ins.len = 2u;
        }
        if (ins.len == 0u || pos + ins.len > effective_len) break;

        uint8_t norm[16]{};
        std::memcpy(norm, code + pos, ins.len);

        if (ins.has_rip_rel && ins.disp_size == 4u &&
            static_cast<size_t>(ins.disp_off) + 4u <= ins.len) {
            std::memset(norm + ins.disp_off, 0, 4u);
        }
        if ((ins.is_direct_call_rel32 || ins.is_direct_jmp_rel32 || ins.is_jcc_rel32) &&
            ins.imm_size == 4u && static_cast<size_t>(ins.imm_off) + 4u <= ins.len) {
            std::memset(norm + ins.imm_off, 0, 4u);
        } else if (ins.is_rel8_branch && ins.imm_size == 1u &&
                   static_cast<size_t>(ins.imm_off) + 1u <= ins.len) {
            norm[ins.imm_off] = 0u;
        }
        bool is_map0 = true;
        uint8_t rex = 0u;
        for (uint8_t k = 0u; k < ins.opcode_off && k < ins.len; ++k) {
            const uint8_t pb = code[pos + k];
            if (pb == 0x0Fu || pb == 0xC4u || pb == 0xC5u || pb == 0x62u) {
                is_map0 = false;
                break;
            }
            if ((pb & 0xF0u) == 0x40u) rex = pb;
        }
        bool is_embedded_tbl = false;
        if (fn_rva != 0u && !ins.has_rip_rel && ins.disp_size == 4u &&
            ins.modrm_off + 1u < ins.len && ins.disp_off == ins.modrm_off + 2u &&
            (code[pos + ins.modrm_off] & 7u) == 4u && ins.base_reg != 4u) {
            const uint8_t  sib       = code[pos + ins.modrm_off + 1u];
            const uint8_t  sib_scale = static_cast<uint8_t>((sib >> 6) & 3u);
            const uint8_t  sib_index = static_cast<uint8_t>(((sib >> 3) & 7u) | ((rex & 0x02u) ? 8u : 0u));
            const uint32_t d32       = static_cast<uint32_t>(ins.disp32);
            if (sib_index != 4u &&
                d32 > fn_rva + static_cast<uint32_t>(pos) &&
                d32 < fn_rva + static_cast<uint32_t>(effective_len)) {
                if (sib_scale == 2u) {
                    if ((d32 - fn_rva) + 4u <= effective_len) {
                        uint32_t first_tgt = 0u;
                        std::memcpy(&first_tgt, code + (d32 - fn_rva), 4u);
                        is_embedded_tbl = (first_tgt >= fn_rva && first_tgt < d32);
                    }
                } else if (sib_scale == 0u) {
                    is_embedded_tbl = (d32 >= 0x10000u);
                }
                if (is_embedded_tbl) {
                    effective_len = static_cast<size_t>(d32 - fn_rva);
                    if (static_cast<size_t>(ins.disp_off) + 4u <= ins.len) {
                        std::memset(norm + ins.disp_off, 0, 4u);
                    }
                }
            }
        }

        for (uint8_t i = 0; i < ins.len; ++i) {
            bh = detail::Fnv1aMixByte(bh, norm[i]);
        }

        if (!is_embedded_tbl && !ins.has_rip_rel && ins.disp_size > 0u &&
            !(ins.is_evex && ins.disp_size == 1u) &&
            ins.disp32 > 0 && ins.disp32 < 0x10000) {
            const bool is_stack_base = (ins.base_reg == 4u) || (rbp_is_frame && ins.base_reg == 5u);
            if (!is_stack_base && ins.base_reg != 0xFFu) {
                dh = detail::Fnv1aMixU32(dh, static_cast<uint32_t>(ins.disp32));
                ++out.disp_count;
            }
        }
        if (!ins.is_branch_or_call && ins.imm_size >= 1u && ins.imm_size <= 4u &&
            ins.opcode_off < ins.len &&
            static_cast<size_t>(ins.imm_off) + ins.imm_size <= ins.len) {
            if (is_map0) {
                const uint8_t op = code[pos + ins.opcode_off];
                const bool is_rsp_alu = (op == 0x81u || op == 0x83u) &&
                                        ins.modrm_off < ins.len &&
                                        (code[pos + ins.modrm_off] & 0xC7u) == 0xC4u &&
                                        (rex & 0x01u) == 0u;
                const bool is_mov_rm = (op == 0xC6u || op == 0xC7u) &&
                                       ins.modrm_off < ins.len &&
                                       (((code[pos + ins.modrm_off] >> 3) & 7u) == 0u);
                const bool is_mov_reg = (op >= 0xB8u && op <= 0xBFu) && ((rex & 0x08u) == 0u);
                if (!is_rsp_alu &&
                    (op == 0x80u || op == 0x81u || op == 0x83u || op == 0x3Cu || op == 0x3Du ||
                     op == 0x69u || op == 0x6Bu || is_mov_rm || is_mov_reg)) {
                    if ((op == 0x83u || op == 0x6Bu) && ins.imm_size == 1u) {
                        const int32_t s = static_cast<int8_t>(code[pos + ins.imm_off]);
                        if (s >= 0x10 && s <= 0x4000) {
                            dh = detail::Fnv1aMixU32(dh, 0x80000000u | static_cast<uint32_t>(s));
                            ++out.disp_count;
                        }
                    } else {
                        uint32_t imm_val = 0u;
                        std::memcpy(&imm_val, code + pos + ins.imm_off, ins.imm_size);
                        if (imm_val >= 0x10u && imm_val <= 0x4000u) {
                            dh = detail::Fnv1aMixU32(dh, 0x80000000u | imm_val);
                            ++out.disp_count;
                        }
                    }
                }
            }
        }

        ++out.insn_count;
        pos += ins.len;
    }

    out.bytes_hashed = static_cast<uint32_t>(pos);
    out.body_hash = (out.insn_count > 0u) ? detail::FinalizeSplitMix64(bh) : 0ULL;
    out.disp_hash = (out.insn_count > 0u) ? detail::FinalizeSplitMix64(dh ^ (static_cast<uint64_t>(out.disp_count) << 32)) : 0ULL;
    return out;
}

inline BodyContractDigest ComputeFunctionBodyContract(const PeView& pe,
                                                      uint32_t fn_rva,
                                                      uint32_t max_bytes = 0u) noexcept {
    const uint32_t span = detail::ResolveFullFunctionSpan(pe, fn_rva, max_bytes);
    if (span == 0u) return BodyContractDigest{};
    const uint8_t* ptr = pe.RvaToPtr(fn_rva, span);
    if (!ptr) return BodyContractDigest{};
    return ComputeNormalizedBodyContract(ptr, span, fn_rva);
}

inline bool VerifyBodyContract(const PeView& pe,
                               uint32_t fn_rva,
                               const BodyContractEntry& spec,
                               BodyContractMode mode = BodyContractMode::kStructDispSafe,
                               BodyContractDigest* out_actual = nullptr) noexcept {
    if (mode == BodyContractMode::kDisabled) return true;
    const bool has_disp = (spec.disp_hash_1 != 0ULL || spec.disp_hash_2 != 0ULL);
    const bool has_body = (spec.body_hash_1 != 0ULL || spec.body_hash_2 != 0ULL);
    if (!fn_rva || (!has_disp && !has_body)) return true;

    const BodyContractDigest actual = ComputeFunctionBodyContract(pe, fn_rva, spec.max_bytes);
    if (out_actual) *out_actual = actual;
    if (actual.insn_count == 0u) return false;

    const bool disp_ok = !has_disp ||
                         (spec.disp_hash_1 != 0ULL && actual.disp_hash == spec.disp_hash_1) ||
                         (spec.disp_hash_2 != 0ULL && actual.disp_hash == spec.disp_hash_2);
    if (mode == BodyContractMode::kStructDispSafe) {
        return disp_ok;
    }
    const bool body_ok = !has_body ||
                         (spec.body_hash_1 != 0ULL && actual.body_hash == spec.body_hash_1) ||
                         (spec.body_hash_2 != 0ULL && actual.body_hash == spec.body_hash_2);
    return disp_ok && body_ok;
}

inline uint64_t ComputeContractTableHash(const BodyContract* table, size_t count) noexcept {
    uint64_t h = 0xCBF29CE484222325ULL;
    auto mix64 = [&](uint64_t v) noexcept {
        h ^= v;
        h *= 0x100000001B3ULL;
    };
    if (!table) return h;
    for (size_t i = 0u; i < count; ++i) {
        mix64(table[i].disp_hash_1);
        mix64(table[i].disp_hash_2);
        mix64(table[i].body_hash_1);
        mix64(table[i].body_hash_2);
    }
    return h;
}

enum class ContractResult { MissingRva, ShortEntry, MissingHash, Mismatch, Verified };

constexpr BodyContractMode ContractModeFromByte(uint8_t value) noexcept {
    return value >= 2u ? BodyContractMode::kStrictBody :
           value == 1u ? BodyContractMode::kStructDispSafe : BodyContractMode::kDisabled;
}

enum class ContractHashPolicy { RequirePrimary, Either };

inline ContractResult CheckInstallContract(const PeView& pe, uint32_t rva, bool entry_ready,
                                           const BodyContractEntry& spec, BodyContractMode mode,
                                           ContractHashPolicy policy) noexcept {
    if (!rva) return ContractResult::MissingRva;
    if (!entry_ready) return ContractResult::ShortEntry;
    if (!spec.disp_hash_1 && !spec.body_hash_1 &&
        (policy == ContractHashPolicy::RequirePrimary || (!spec.disp_hash_2 && !spec.body_hash_2)))
        return ContractResult::MissingHash;
    return VerifyBodyContract(pe, rva, spec, mode) ? ContractResult::Verified : ContractResult::Mismatch;
}

struct BatchContractVerifyResult {
    uint32_t checked  = 0u;
    uint32_t verified = 0u;
    uint32_t slept    = 0u;
};

struct BodyContractTarget {
    BodyContract entry{};
    uint32_t     rva     = 0u;
    bool         enabled = true;
};

inline void AppendSleptContractName(char* dst, size_t dst_cap, size_t& pos, const char* name) noexcept {
    if (!dst || dst_cap == 0u || !name || !name[0]) return;
    if (pos + 2u >= dst_cap) return;
    if (pos > 0u) {
        dst[pos++] = ',';
    }
    const size_t nlen  = std::strlen(name);
    const size_t avail = dst_cap - 1u - pos;
    const size_t cp    = (nlen < avail) ? nlen : avail;
    std::memcpy(dst + pos, name, cp);
    pos += cp;
    dst[pos] = '\0';
}

// Keep the host's report layout and the order of names in its fixed buffers.
class ContractCoverage {
    size_t slept_pos_ = 0, skipped_pos_ = 0;
public:
    template<class Report>
    void Record(Report& report, ContractResult result, const char* name) noexcept {
        if constexpr (requires { report.body_contracts_total; }) {
            ++report.body_contracts_total;
            if (result != ContractResult::Verified && result != ContractResult::Mismatch) {
                if (result == ContractResult::MissingRva) ++report.body_contracts_missing_rva;
                else if (result == ContractResult::ShortEntry) ++report.body_contracts_short;
                else ++report.body_contracts_missing_hash;
                AppendSleptContractName(report.body_contract_skipped_names,
                                        sizeof(report.body_contract_skipped_names), skipped_pos_, name);
                return;
            }
        }
        if (result == ContractResult::Mismatch || result == ContractResult::Verified)
            ++report.body_contracts_checked;
        if (result == ContractResult::Mismatch) {
            ++report.body_contracts_slept;
            AppendSleptContractName(report.body_contract_slept_names,
                                    sizeof(report.body_contract_slept_names), slept_pos_, name);
        }
    }
};

namespace detail {

template <typename SleepFn>
inline void InvokeSleepCallback(SleepFn&& on_sleep,
                                size_t index,
                                const BodyContract& spec,
                                const BodyContractDigest& actual) noexcept {
    if constexpr (std::is_invocable_v<SleepFn&, size_t, const BodyContract&, const BodyContractDigest&>) {
        on_sleep(index, spec, actual);
    } else if constexpr (std::is_invocable_v<SleepFn&, size_t, const BodyContract&>) {
        on_sleep(index, spec);
    } else {
        on_sleep(index);
    }
}

}

template <typename SleepFn>
inline BatchContractVerifyResult VerifyAndAutoSleepContracts(
    const PeView&       pe,
    const BodyContract* table,
    const uint32_t*     rvas,
    size_t              count,
    BodyContractMode    mode,
    SleepFn&&           on_sleep) noexcept {
    BatchContractVerifyResult res{};
    if (mode == BodyContractMode::kDisabled || !table || !rvas || count == 0u) {
        return res;
    }
    for (size_t i = 0u; i < count; ++i) {
        const uint32_t rva = rvas[i];
        const BodyContract& spec = table[i];
        if (rva == 0u || (spec.disp_hash_1 == 0ULL && spec.disp_hash_2 == 0ULL &&
                          spec.body_hash_1 == 0ULL && spec.body_hash_2 == 0ULL)) {
            continue;
        }
        ++res.checked;
        BodyContractDigest actual{};
        if (VerifyBodyContract(pe, rva, spec, mode, &actual)) {
            ++res.verified;
        } else {
            ++res.slept;
            detail::InvokeSleepCallback(on_sleep, i, spec, actual);
        }
    }
    return res;
}

template <typename SleepFn>
inline BatchContractVerifyResult VerifyAndAutoSleepContracts(
    const PeView&             pe,
    const BodyContractTarget* targets,
    size_t                    count,
    BodyContractMode          mode,
    SleepFn&&                 on_sleep) noexcept {
    BatchContractVerifyResult res{};
    if (mode == BodyContractMode::kDisabled || !targets || count == 0u) {
        return res;
    }
    for (size_t i = 0u; i < count; ++i) {
        const BodyContractTarget& t = targets[i];
        if (!t.enabled || t.rva == 0u ||
            (t.entry.disp_hash_1 == 0ULL && t.entry.disp_hash_2 == 0ULL &&
             t.entry.body_hash_1 == 0ULL && t.entry.body_hash_2 == 0ULL)) {
            continue;
        }
        ++res.checked;
        BodyContractDigest actual{};
        if (VerifyBodyContract(pe, t.rva, t.entry, mode, &actual)) {
            ++res.verified;
        } else {
            ++res.slept;
            detail::InvokeSleepCallback(on_sleep, i, t.entry, actual);
        }
    }
    return res;
}

struct BodyContractDumpRow {
    const char* name         = nullptr;
    const char* binding_expr = nullptr;
    uint32_t    rva          = 0u;
    uint16_t    max_bytes    = 0u;
    uint64_t    prev_disp_h1 = 0ULL;
    uint64_t    prev_body_h1 = 0ULL;
    uint64_t    prev_disp_h2 = 0ULL;
    uint64_t    prev_body_h2 = 0ULL;
};

struct BodyContractDumpOptions {
    const char* game_label     = "Clausewitz";
    const char* macro_name     = "BODY_CONTRACT_SLOTS";
    const char* refresh_cmd    = nullptr;
    const char* format_comment = nullptr;
};

inline bool DumpBodyContractsHeader(const PeView&                  pe,
                                    const BodyContractDumpRow*     rows,
                                    size_t                         count,
                                    const char*                    out_header_path,
                                    const BodyContractDumpOptions& opts = {}) noexcept {
    if (!pe.valid || !out_header_path || !out_header_path[0]) return false;
    if (count > 0u && !rows) return false;

    FILE* fp = nullptr;
#if defined(_MSC_VER)
    if (fopen_s(&fp, out_header_path, "wb") != 0 || !fp) return false;
#else
    fp = std::fopen(out_header_path, "wb");
    if (!fp) return false;
#endif

    const char* game_label = (opts.game_label && opts.game_label[0]) ? opts.game_label : "Clausewitz";
    const char* macro_name = (opts.macro_name && opts.macro_name[0]) ? opts.macro_name : "BODY_CONTRACT_SLOTS";

    std::fprintf(fp, "#pragma once\n");
    std::fprintf(fp, "#include <cstdint>\n\n");
    std::fprintf(fp, "// Auto-generated Normalized Body & Struct-Displacement Contracts for %s.\n", game_label);
    std::fprintf(fp, "// Source PE: ts=0x%08X img=0x%X\n", pe.timestamp, pe.size_of_image);
    if (opts.refresh_cmd && opts.refresh_cmd[0]) {
        std::fprintf(fp, "// Refresh after any %s game update via:\n", game_label);
        std::fprintf(fp, "//   %s\n", opts.refresh_cmd);
    }
    if (opts.format_comment && opts.format_comment[0]) {
        std::fprintf(fp, "// Format: %s\n", opts.format_comment);
    } else {
        std::fprintf(fp, "// Format: X(name, binding, disp_hash_1, disp_hash_2, body_hash_1, body_hash_2)\n");
    }

    if (count == 0u) {
        std::fprintf(fp, "#define %s(X)\n", macro_name);
        std::fclose(fp);
        return true;
    }

    std::fprintf(fp, "#define %s(X) \\\n", macro_name);
    for (size_t i = 0u; i < count; ++i) {
        const BodyContractDumpRow& r = rows[i];
        const BodyContractDigest d = r.rva
            ? ComputeFunctionBodyContract(pe, r.rva, r.max_bytes)
            : BodyContractDigest{};
        const uint64_t pri_dh = (d.disp_hash != 0ULL) ? d.disp_hash : r.prev_disp_h1;
        const uint64_t sec_dh = (d.disp_hash != 0ULL)
            ? ((r.prev_disp_h1 != 0ULL && r.prev_disp_h1 != d.disp_hash)
                   ? r.prev_disp_h1
                   : ((r.prev_disp_h2 != 0ULL && r.prev_disp_h2 != d.disp_hash) ? r.prev_disp_h2 : 0ULL))
            : r.prev_disp_h2;
        const uint64_t pri_bh = (d.body_hash != 0ULL) ? d.body_hash : r.prev_body_h1;
        const uint64_t sec_bh = (d.body_hash != 0ULL)
            ? ((r.prev_body_h1 != 0ULL && r.prev_body_h1 != d.body_hash)
                   ? r.prev_body_h1
                   : ((r.prev_body_h2 != 0ULL && r.prev_body_h2 != d.body_hash) ? r.prev_body_h2 : 0ULL))
            : r.prev_body_h2;
        const char* nm   = (r.name && r.name[0]) ? r.name : "Unnamed";
        const char* bind = (r.binding_expr && r.binding_expr[0]) ? r.binding_expr : "0";
        const char* cont = (i + 1u < count) ? " \\" : "";
        std::fprintf(fp,
                     "    X(\"%s\", %s, 0x%016llXULL, 0x%016llXULL, 0x%016llXULL, 0x%016llXULL)%s\n",
                     nm, bind,
                     static_cast<unsigned long long>(pri_dh),
                     static_cast<unsigned long long>(sec_dh),
                     static_cast<unsigned long long>(pri_bh),
                     static_cast<unsigned long long>(sec_bh),
                     cont);
    }
    std::fclose(fp);
    return true;
}

inline BodyContractDigest ComputeTransitiveBodyContract(const PeView& pe,
                                                        uint32_t root_rva,
                                                        const uint32_t* dep_rvas,
                                                        size_t dep_count,
                                                        uint32_t max_bytes = 0u) noexcept {
    BodyContractDigest out = ComputeFunctionBodyContract(pe, root_rva, max_bytes);
    if (out.disp_hash == 0ULL || !dep_rvas || dep_count == 0u) {
        return out;
    }
    uint64_t dh = out.disp_hash;
    uint64_t bh = out.body_hash;
    for (size_t i = 0u; i < dep_count; ++i) {
        if (dep_rvas[i] == 0u) continue;
        const BodyContractDigest dd = ComputeFunctionBodyContract(pe, dep_rvas[i], max_bytes);
        if (dd.disp_hash == 0ULL) continue;
        dh ^= dd.disp_hash + 0x9E3779B97F4A7C15ULL + (dh << 6) + (dh >> 2);
        bh ^= dd.body_hash + 0x9E3779B97F4A7C15ULL + (bh << 6) + (bh >> 2);
        out.bytes_hashed += dd.bytes_hashed;
        out.insn_count   += dd.insn_count;
        out.disp_count   += dd.disp_count;
    }
    out.disp_hash = detail::FinalizeSplitMix64(dh);
    out.body_hash = detail::FinalizeSplitMix64(bh);
    return out;
}

}
