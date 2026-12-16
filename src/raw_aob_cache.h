#pragma once
#include "sig_engine.h"
#include "x64_len_dec.h"
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <unordered_map>
#include <vector>

namespace sig_engine {

inline uint32_t PickByteRarityScore(uint8_t b) noexcept {
    switch (b) {
        case 0x00u: case 0xFFu: case 0xCCu: case 0x90u: return 1u;
        case 0x48u: case 0x8Bu: case 0x89u: case 0x24u:
        case 0x4Cu: case 0x41u: case 0xE8u: case 0x0Fu:
        case 0x83u: case 0x85u: case 0x44u: case 0x49u: return 3u;
        case 0x74u: case 0x75u: case 0x8Du: case 0xC3u:
        case 0x55u: case 0x57u: case 0x56u: case 0x53u:
        case 0xECu: case 0x01u: case 0x08u: case 0x10u: return 6u;
        default: return 12u;
    }
}

inline bool ContainsBytes(const uint8_t* hay,
                          size_t hay_len,
                          const uint8_t* needle,
                          size_t needle_len) noexcept {
    if (!hay || !needle || needle_len == 0u || hay_len < needle_len) return false;
    const uint8_t* cur = hay;
    const uint8_t* const end = hay + (hay_len - needle_len) + 1u;
    const uint8_t first = needle[0];
    while (cur < end) {
        const auto* hit = static_cast<const uint8_t*>(
            std::memchr(cur, first, static_cast<size_t>(end - cur)));
        if (!hit) return false;
        if (needle_len == 1u || std::memcmp(hit, needle, needle_len) == 0) {
            return true;
        }
        cur = hit + 1u;
    }
    return false;
}

inline bool ContainsImm32(const uint8_t* hay, size_t hay_len, uint32_t imm) noexcept {
    uint8_t b[4];
    std::memcpy(b, &imm, 4);
    return ContainsBytes(hay, hay_len, b, 4);
}

inline bool ContainsImm64(const uint8_t* hay, size_t hay_len, uint64_t imm) noexcept {
    uint8_t b[8];
    std::memcpy(b, &imm, 8);
    return ContainsBytes(hay, hay_len, b, 8);
}

uint32_t FastFindUniqueRaw(const PeView& pe,
                           const uint8_t* pat,
                           const uint8_t* mask,
                           size_t len,
                           bool allow_auto_wildcard = true,
                           uint32_t* out_aw_rescued = nullptr);

inline uint32_t FastFindUniqueRaw(const PeView& pe,
                                  const uint8_t* pat,
                                  size_t len,
                                  uint32_t* out_aw_rescued = nullptr) {
    return FastFindUniqueRaw(pe, pat, nullptr, len, true, out_aw_rescued);
}

template <typename Fn>
inline void FastForEachRaw(const PeView& pe,
                           const uint8_t* pat,
                           const uint8_t* mask,
                           size_t len,
                           Fn&& cb) {
    if (!pe.text.ptr || !pat || len == 0u) return;
    const uint8_t* const text = pe.text.ptr;
    const uint32_t ts = pe.text.SpanSize();
    if (len > ts) return;

    size_t best_off = 0u;
    uint32_t best_score = 0u;
    bool has_anchor = false;
    for (size_t j = 0u; j < len; ++j) {
        if (mask && mask[j] == 0u) continue;
        const uint32_t sc = PickByteRarityScore(pat[j]);
        if (!has_anchor || sc > best_score) {
            best_score = sc;
            best_off = j;
            has_anchor = true;
        }
    }
    if (!has_anchor) return;

    const uint8_t anchor = pat[best_off];
    const uint32_t max_start = ts - static_cast<uint32_t>(len);
    const uint8_t* cur = text + best_off;
    const uint8_t* const end_ptr = text + max_start + best_off + 1u;
    while (cur < end_ptr) {
        const auto* hit = static_cast<const uint8_t*>(
            std::memchr(cur, anchor, static_cast<size_t>(end_ptr - cur)));
        if (!hit) break;
        const uint32_t s = static_cast<uint32_t>((hit - text) - static_cast<ptrdiff_t>(best_off));
        bool ok = true;
        if (!mask) {
            ok = (std::memcmp(text + s, pat, len) == 0);
        } else {
            for (size_t j = 0u; j < len; ++j) {
                if (mask[j] && text[s + j] != pat[j]) {
                    ok = false;
                    break;
                }
            }
        }
        if (ok) {
            if (!cb(s)) break;
        }
        cur = hit + 1u;
    }
}

template <typename Fn>
inline void ForEachCallTo(const PeView& pe, uint32_t target_rva, Fn&& cb) {
    if (!target_rva || !pe.text.ptr) return;
    if (pe.code_index) {
        const auto [lo, hi] = pe.code_index->FindRipXrefs(target_rva);
        for (const auto* it = lo; it != hi; ++it) {
            if (it->kind == kRipXrefCall && pe.IsTextRva(it->insn_rva, 5u)) {
                if (!cb(it->insn_rva)) break;
            }
        }
        return;
    }
    for (const auto& fn : pe.pdata_fns) {
        if (fn.end_rva <= fn.begin_rva || !pe.IsTextRva(fn.begin_rva, fn.end_rva - fn.begin_rva)) {
            continue;
        }
        const uint32_t sz = fn.end_rva - fn.begin_rva;
        const uint8_t* p = pe.RvaToPtr(fn.begin_rva, sz);
        if (!p) continue;
        bool stop = false;
        for (uint32_t off = 0u, step = 0u; off < sz; off += step) {
            const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(p + off, sz - off);
            if (ins.len == 0u || off + ins.len > sz) break;
            step = ins.len;
            if (ins.is_direct_call_rel32 &&
                static_cast<int64_t>(fn.begin_rva + off + ins.len) + ins.rel32 ==
                    static_cast<int64_t>(target_rva)) {
                if (!cb(fn.begin_rva + off)) {
                    stop = true;
                    break;
                }
            }
        }
        if (stop) break;
    }
}

template <typename Fn>
inline void ForEachDataXrefTo(const PeView& pe, uint32_t target_rva, Fn&& cb) {
    if (!target_rva || !pe.text.ptr) return;
    if (pe.code_index) {
        const auto [lo, hi] = pe.code_index->FindRipXrefs(target_rva);
        for (const auto* it = lo; it != hi; ++it) {
            if (it->kind == kRipXrefData && pe.IsTextRva(it->insn_rva, 6u)) {
                if (!cb(it->insn_rva, it->opcode)) break;
            }
        }
        return;
    }
    std::vector<std::vector<RipXrefHit>> hits;
    BatchFindRipXrefs(pe, &target_rva, 1u, hits);
    if (!hits.empty()) {
        for (const auto& h : hits[0]) {
            if (pe.IsTextRva(h.insn_rva, 6u)) {
                if (!cb(h.insn_rva, h.opcode)) break;
            }
        }
    }
}

struct ParallelRawAobCache {
    static constexpr uint32_t kNil      = 0xFFFFFFFFu;
    static constexpr uint32_t kUnmasked = 0xFFFFFFFFu;

    struct Entry {
        uint64_t hash_key    = 0u;
        uint32_t data_off    = 0u;
        uint32_t mask_off    = kUnmasked;
        uint16_t len         = 0u;
        uint16_t anchor_off  = 0u;
        uint32_t hit_count   = 0u;
        uint32_t first_rva   = 0u;
        bool     collect_all = false;
        std::vector<uint32_t> all_rvas;
    };

    std::vector<uint8_t> arena;
    std::vector<Entry>   entries;
    std::unordered_map<uint64_t, std::vector<uint32_t>> by_hash;
    size_t   max_collect_all       = 4096u;
    bool     rescue_collect_all    = true;
    uint32_t auto_wildcard_rescued = 0u;

    static uint64_t ComputeHash(const uint8_t* pat, const uint8_t* mask, size_t len) noexcept {
        uint64_t h = 14695981039346656037ULL;
        const uint8_t mflag = mask ? 1u : 0u;
        h ^= static_cast<uint64_t>(len);
        h *= 1099511628211ULL;
        h ^= mflag;
        h *= 1099511628211ULL;
        for (size_t i = 0u; i < len; ++i) {
            const uint8_t mv = mask ? (mask[i] ? 1u : 0u) : 1u;
            const uint8_t bv = mv ? pat[i] : 0u;
            h ^= bv;
            h *= 1099511628211ULL;
            if (mask) {
                h ^= mv;
                h *= 1099511628211ULL;
            }
        }
        return h;
    }

    bool EntryMatches(const Entry& e, const uint8_t* pat, const uint8_t* mask, size_t len) const noexcept {
        if (e.len != len) return false;
        const bool e_masked = (e.mask_off != kUnmasked);
        if (e_masked != (mask != nullptr)) return false;
        const uint8_t* ep = arena.data() + e.data_off;
        if (!mask) {
            return std::memcmp(ep, pat, len) == 0;
        }
        const uint8_t* em = arena.data() + e.mask_off;
        for (size_t i = 0u; i < len; ++i) {
            const uint8_t mv = mask[i] ? 1u : 0u;
            if (em[i] != mv) return false;
            if (mv && ep[i] != pat[i]) return false;
        }
        return true;
    }

    void Clear() noexcept {
        arena.clear();
        entries.clear();
        by_hash.clear();
        auto_wildcard_rescued = 0u;
    }

    void Add(const uint8_t* pat, const uint8_t* mask, size_t len, bool collect_all = false);

    void RegisterUnique(const uint8_t* pat, const uint8_t* mask, size_t len) {
        Add(pat, mask, len, false);
    }
    void RegisterUnique(const uint8_t* pat, size_t len) {
        Add(pat, nullptr, len, false);
    }

    void RegisterCollectAll(const uint8_t* pat, const uint8_t* mask, size_t len) {
        Add(pat, mask, len, true);
    }
    void RegisterCollectAll(const uint8_t* pat, size_t len) {
        Add(pat, nullptr, len, true);
    }

    void ScanParallel(const PeView& pe);

    bool LookupUnique(const uint8_t* pat, const uint8_t* mask, size_t len, uint32_t& out_rva) const;
    bool LookupUnique(const uint8_t* pat, size_t len, uint32_t& out_rva) const {
        return LookupUnique(pat, nullptr, len, out_rva);
    }

    const std::vector<uint32_t>* LookupAll(const uint8_t* pat, const uint8_t* mask, size_t len) const;
    const std::vector<uint32_t>* LookupAll(const uint8_t* pat, size_t len) const {
        return LookupAll(pat, nullptr, len);
    }
};

} // namespace sig_engine
