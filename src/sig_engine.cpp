#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include "sig_engine.h"
#include "x64_len_dec.h"
#include <algorithm>
#include <array>
#include <atomic>
#include <cstring>
#include <cwchar>
#include <thread>
#include <utility>

namespace sig_engine {

namespace {

constexpr std::array<uint32_t, 256> MakeCrc32Table() noexcept {
    std::array<uint32_t, 256> tbl{};
    for (uint32_t i = 0; i < 256u; ++i) {
        uint32_t c = i;
        for (int k = 0; k < 8; ++k) {
            c = (c & 1u) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
        }
        tbl[i] = c;
    }
    return tbl;
}

constexpr std::array<uint32_t, 256> kCrc32Table = MakeCrc32Table();

constexpr std::array<uint8_t, 256> MakeMap0ModrmImmMask() noexcept {
    std::array<uint8_t, 256> tbl{};
    for (uint32_t op = 0; op < 256u; ++op) {
        uint8_t m = 0;
        if (op < 0x40u && (op & 7u) < 4u) {
            m = 1u;
        } else if (op == 0x63u) {
            m = 1u;
        } else if (op == 0x69u || op == 0x81u || op == 0xC7u) {
            m = 4u | 8u;
        } else if (op == 0x6Bu || op == 0x80u || op == 0x83u ||
                   op == 0xC0u || op == 0xC1u || op == 0xC6u) {
            m = 2u;
        } else if (op == 0x82u || (op >= 0x84u && op <= 0x8Fu) ||
                   (op >= 0xD0u && op <= 0xD3u) || (op >= 0xD8u && op <= 0xDFu) ||
                   op == 0xFEu || op == 0xFFu) {
            m = 1u;
        } else if (op == 0xF6u) {
            m = 1u | 2u;
        } else if (op == 0xF7u) {
            m = 1u | 4u | 8u;
        }
        tbl[op] = m;
    }
    return tbl;
}

constexpr std::array<uint8_t, 256> kMap0ModrmImmMask = MakeMap0ModrmImmMask();

inline unsigned CalcWorkerCount(const PeView& pe, size_t max_chunks) noexcept {
    if (!pe.allow_parallel) return 1u;
    unsigned hw = std::thread::hardware_concurrency();
    if (hw == 0u) hw = 4u;
    if (hw > 8u) hw = 8u;
    if (max_chunks < static_cast<size_t>(hw)) {
        hw = static_cast<unsigned>(max_chunks);
    }
    return (hw == 0u) ? 1u : hw;
}

inline bool IsSpecialNonDataSection(const char* name) noexcept {
    return std::strcmp(name, ".pdata") == 0 ||
           std::strcmp(name, ".rsrc") == 0 ||
           std::strcmp(name, ".reloc") == 0;
}

// Isolated POD SEH helper — no C++ objects with destructors allowed in SEH functions.
bool SafeCopyBytes(uintptr_t src, void* dst, size_t len) {
    if (!src || !dst || len == 0) return false;
    __try {
        std::memcpy(dst, reinterpret_cast<const void*>(src), len);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

bool SafeProbeHeaders(uintptr_t base,
                      uint64_t& out_image_base,
                      uint32_t& out_size_of_image,
                      uint32_t& out_timestamp,
                      uint32_t& out_checksum,
                      uint32_t& out_import_rva,
                      uint32_t& out_import_sz,
                      uint32_t& out_exc_rva,
                      uint32_t& out_exc_sz,
                      uint32_t& out_sec_offset,
                      uint16_t& out_num_secs) {
    __try {
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
        if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
        if (dos->e_lfanew < 0 || dos->e_lfanew > 0x10000) return false;
        const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + static_cast<size_t>(dos->e_lfanew));
        if (nt->Signature != IMAGE_NT_SIGNATURE) return false;
        if (nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64) return false;
        if (nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return false;

        out_image_base    = nt->OptionalHeader.ImageBase;
        out_size_of_image = nt->OptionalHeader.SizeOfImage;
        out_timestamp     = nt->FileHeader.TimeDateStamp;
        out_checksum      = nt->OptionalHeader.CheckSum;
        out_num_secs      = nt->FileHeader.NumberOfSections;
        out_sec_offset    = static_cast<uint32_t>(
            static_cast<size_t>(dos->e_lfanew) +
            offsetof(IMAGE_NT_HEADERS64, OptionalHeader) +
            nt->FileHeader.SizeOfOptionalHeader);

        if (nt->OptionalHeader.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_IMPORT) {
            const auto& imp = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
            out_import_rva = imp.VirtualAddress;
            out_import_sz  = imp.Size;
        }
        if (nt->OptionalHeader.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_EXCEPTION) {
            const auto& exc = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
            out_exc_rva = exc.VirtualAddress;
            out_exc_sz  = exc.Size;
        }
        return out_size_of_image >= 0x1000 && out_num_secs > 0 && out_num_secs <= 128;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

inline bool MatchAobAt(const uint8_t* buf, const uint8_t* pat, const uint8_t* msk, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        if (msk[i] && buf[i] != pat[i]) return false;
    }
    return true;
}

inline uint8_t X64ByteCommonness(uint8_t b) {
    switch (b) {
        case 0x00: return 100;
        case 0x48: return 95;
        case 0xFF: case 0xCC: case 0x8B: case 0x89: case 0x24: return 85;
        case 0x4C: case 0x49: case 0x41: case 0x44: case 0x40: case 0x83: case 0x8D: return 75;
        case 0x0F: case 0xE8: case 0xE9: case 0x74: case 0x75: case 0x85: case 0xC3:
        case 0x90: case 0x01: case 0x08: case 0x10: case 0x18: case 0x20: case 0x57:
        case 0x56: case 0x53: case 0x55: case 0x33: case 0xC0: case 0xC1: case 0xC9: return 60;
        default: return 10;
    }
}

void PickRareProbeOffsets(const uint8_t* pat, const uint8_t* msk, size_t len,
                          size_t& out_rare1, size_t& out_rare2) {
    out_rare1 = 0;
    out_rare2 = 0;
    uint8_t best1 = 255, best2 = 255;
    for (size_t i = 0; i < len; ++i) {
        if (!msk[i]) continue;
        const uint8_t sc = X64ByteCommonness(pat[i]);
        if (sc < best1) {
            best2 = best1; out_rare2 = out_rare1;
            best1 = sc;    out_rare1 = i;
        } else if (sc < best2) {
            best2 = sc;    out_rare2 = i;
        }
    }
    if (best2 == 255) out_rare2 = out_rare1;
}

template <typename OnHitFn>
void ScanTextLinear(const PeView& pe, const AobPattern& p, OnHitFn&& on_hit) {
    const uint8_t* t_ptr = pe.text.ptr;
    const uint32_t t_va  = pe.text.va;
    const uint32_t t_len = pe.text.SpanSize();
    if (p.len == 0 || p.anchor_len == 0 || p.len > t_len) return;

    size_t r1 = 0, r2 = 0;
    PickRareProbeOffsets(p.bytes, p.mask, p.len, r1, r2);
    const uint8_t b1 = p.bytes[r1];
    const uint8_t b2 = p.bytes[r2];
    const uint8_t* cur = t_ptr + r1;
    const uint8_t* end = t_ptr + (t_len - p.len + r1 + 1);

    while (cur < end) {
        const auto* hit = static_cast<const uint8_t*>(
            std::memchr(cur, b1, static_cast<size_t>(end - cur)));
        if (!hit) break;
        const uint8_t* cand = hit - r1;
        if (cand[r2] == b2 && MatchAobAt(cand, p.bytes, p.mask, p.len)) {
            if (!on_hit(t_va + static_cast<uint32_t>(cand - t_ptr))) break;
        }
        cur = hit + 1;
    }
}

inline void RecordHit(AobHitList& h, uint32_t rva) {
    if (h.hit_count == 0) {
        h.first_rva = rva;
        h.hit_count = 1;
    } else if (h.hit_count == 1) {
        if (h.first_rva == rva) return;
        h.second_rva = rva;
        h.hit_count = 2;
    } else {
        ++h.hit_count;
    }
}

inline void MergeHitList(AobHitList& dst, const AobHitList& src) {
    if (src.hit_count == 0) return;
    RecordHit(dst, src.first_rva);
    if (src.hit_count >= 2) {
        RecordHit(dst, src.second_rva);
        if (src.hit_count > 2) {
            dst.hit_count += (src.hit_count - 2);
        }
    }
}

inline bool MatchesCandidateInsn(const uint8_t* t_ptr,
                                 uint32_t t_va,
                                 uint32_t insn_off,
                                 uint32_t pos,
                                 const sig_x64::InsnInfo& ins,
                                 bool is_rel32,
                                 uint32_t expected_target,
                                 uint8_t& out_opcode) {
    if (ins.len == 0) return false;
    if (is_rel32) {
        if (!ins.is_direct_call_rel32 && !ins.is_direct_jmp_rel32) return false;
        if (insn_off + ins.opcode_off != pos) return false;
        const int64_t tgt = static_cast<int64_t>(t_va + insn_off) + ins.len + ins.rel32;
        if (tgt != static_cast<int64_t>(expected_target)) return false;
        out_opcode = t_ptr[insn_off + ins.opcode_off];
        return true;
    }
    if (!ins.has_rip_rel || ins.disp_size != 4) return false;
    if (insn_off + ins.modrm_off != pos) return false;
    const int64_t tgt = static_cast<int64_t>(t_va + insn_off) + ins.len + ins.disp32;
    if (tgt != static_cast<int64_t>(expected_target)) return false;
    out_opcode = t_ptr[insn_off + ins.opcode_off];
    return true;
}

bool VerifyRipXref(const PeView& pe,
                   const uint8_t* t_ptr,
                   uint32_t t_va,
                   uint32_t t_len,
                   uint32_t pos,
                   bool is_rel32,
                   uint32_t expected_target,
                   RipXrefHit& out) {
    const uint32_t pos_rva = t_va + pos;
    uint32_t fn_beg = 0, fn_end = 0;
    const bool in_fn = pe.LookupFunction(pos_rva, fn_beg, fn_end);
    const uint32_t limit_end = (in_fn && fn_end >= t_va && (fn_end - t_va) <= t_len)
                                   ? (fn_end - t_va)
                                   : t_len;

    if (in_fn && fn_beg >= t_va && pos_rva >= fn_beg && (pos_rva - fn_beg) <= 32768u) {
        uint32_t cur = fn_beg - t_va;
        bool synced = true;
        while (cur < pos) {
            const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(t_ptr + cur, limit_end - cur);
            if (ins.len == 0) {
                synced = false;
                break;
            }
            if (cur + ins.len > pos) {
                uint8_t op = 0;
                if (MatchesCandidateInsn(t_ptr, t_va, cur, pos, ins, is_rel32, expected_target, op)) {
                    out.insn_rva   = t_va + cur;
                    out.fn_begin   = fn_beg;
                    out.target_rva = expected_target;
                    out.opcode     = op;
                    return true;
                }
                return false;
            }
            cur += ins.len;
        }
        if (synced && cur == pos) {
            if (!is_rel32) return false;
            const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(t_ptr + cur, limit_end - cur);
            uint8_t op = 0;
            if (MatchesCandidateInsn(t_ptr, t_va, cur, pos, ins, true, expected_target, op)) {
                out.insn_rva   = t_va + cur;
                out.fn_begin   = fn_beg;
                out.target_rva = expected_target;
                out.opcode     = op;
                return true;
            }
            return false;
        }
    }

    const uint32_t win_floor = (in_fn && fn_beg >= t_va) ? (fn_beg - t_va) : 0u;
    const uint32_t win_start = (pos > win_floor + 64u) ? (pos - 64u) : win_floor;
    {
        uint32_t cur = win_start;
        while (cur < pos) {
            const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(t_ptr + cur, limit_end - cur);
            if (ins.len == 0) {
                ++cur;
                continue;
            }
            if (cur + ins.len > pos) {
                uint8_t op = 0;
                if (MatchesCandidateInsn(t_ptr, t_va, cur, pos, ins, is_rel32, expected_target, op)) {
                    out.insn_rva   = t_va + cur;
                    out.fn_begin   = in_fn ? fn_beg : 0u;
                    out.target_rva = expected_target;
                    out.opcode     = op;
                    return true;
                }
                break;
            }
            cur += ins.len;
        }
        if (cur == pos && is_rel32) {
            const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(t_ptr + cur, limit_end - cur);
            uint8_t op = 0;
            if (MatchesCandidateInsn(t_ptr, t_va, cur, pos, ins, true, expected_target, op)) {
                out.insn_rva   = t_va + cur;
                out.fn_begin   = in_fn ? fn_beg : 0u;
                out.target_rva = expected_target;
                out.opcode     = op;
                return true;
            }
        }
    }

    if (is_rel32) {
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(t_ptr + pos, limit_end - pos);
        uint8_t op = 0;
        if (MatchesCandidateInsn(t_ptr, t_va, pos, pos, ins, true, expected_target, op)) {
            out.insn_rva   = t_va + pos;
            out.fn_begin   = in_fn ? fn_beg : 0u;
            out.target_rva = expected_target;
            out.opcode     = op;
            return true;
        }
        return false;
    }

    const uint32_t max_back = ((pos - win_floor) < 10u) ? (pos - win_floor) : 10u;
    for (uint32_t back = max_back; back >= 1u; --back) {
        const uint32_t cand_off = pos - back;
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(t_ptr + cand_off, limit_end - cand_off);
        uint8_t op = 0;
        if (MatchesCandidateInsn(t_ptr, t_va, cand_off, pos, ins, false, expected_target, op)) {
            out.insn_rva   = t_va + cand_off;
            out.fn_begin   = in_fn ? fn_beg : 0u;
            out.target_rva = expected_target;
            out.opcode     = op;
            return true;
        }
    }
    return false;
}

void BuildCacheFilePath(const wchar_t* cache_dir,
                        const wchar_t* file_prefix,
                        uint32_t pe_timestamp,
                        uint32_t pe_size_of_image,
                        wchar_t* out_path,
                        size_t out_chars) {
    const size_t dir_len = std::wcslen(cache_dir);
    const wchar_t* sep = (dir_len > 0 && (cache_dir[dir_len - 1] == L'\\' || cache_dir[dir_len - 1] == L'/'))
                             ? L""
                             : L"\\";
    const wchar_t* pfx = (file_prefix && file_prefix[0]) ? file_prefix : L"sigs";
    _snwprintf_s(out_path, out_chars, _TRUNCATE, L"%s%s%s_%08X_%08X.cache",
                 cache_dir, sep, pfx, pe_timestamp, pe_size_of_image);
}

#pragma pack(push, 1)
struct CacheHeader {
    uint32_t magic;
    uint32_t version;
    uint32_t crc32;
    uint32_t pe_timestamp;
    uint32_t pe_size_of_image;
    uint32_t pe_checksum;
    uint64_t table_hash;
    uint32_t rva_count;
    uint32_t off_count;
    uint32_t extra_bytes;
    uint32_t reserved;
};
#pragma pack(pop)

}

void ComputeBestAnchor(const uint8_t* mask, size_t len, uint8_t& out_off, uint8_t& out_len) {
    size_t best_off = 0, best_len = 0;
    size_t cur_off = 0, cur_len = 0;
    for (size_t i = 0; i < len; ++i) {
        if (mask[i] != 0) {
            if (cur_len == 0) {
                if (i > 255) break;
                cur_off = i;
            }
            if (cur_len < 255) ++cur_len;
            if (cur_len > best_len) {
                best_off = cur_off;
                best_len = cur_len;
            }
        } else {
            cur_len = 0;
        }
    }
    out_off = static_cast<uint8_t>(best_off);
    out_len = static_cast<uint8_t>(best_len);
}

uint64_t Fnv1a64(const void* data, size_t len, uint64_t seed) {
    const auto* p = static_cast<const uint8_t*>(data);
    uint64_t h = seed;
    for (size_t i = 0; i < len; ++i) {
        h ^= p[i];
        h *= 1099511628211ULL;
    }
    return h;
}

uint32_t Crc32(const void* data, size_t len, uint32_t seed) {
    if (!data || len == 0) return seed;
    const auto* p = static_cast<const uint8_t*>(data);
    uint32_t c = ~seed;
    for (size_t i = 0; i < len; ++i) {
        c = kCrc32Table[(c ^ p[i]) & 0xFFu] ^ (c >> 8);
    }
    return ~c;
}

bool PeView::InitFromMappedImage(uintptr_t module_base, bool is_live_relocated) {
    *this = PeView{};
    if (!module_base) return false;

    uint32_t exc_dir_rva = 0;
    uint32_t exc_dir_sz = 0;
    uint32_t sec_offset = 0;
    uint16_t num_secs = 0;
    if (!SafeProbeHeaders(module_base, image_base, size_of_image, timestamp, checksum,
                          import_dir_rva, import_dir_sz, exc_dir_rva, exc_dir_sz,
                          sec_offset, num_secs)) {
        return false;
    }

    base = module_base;
    ptr_base = is_live_relocated ? static_cast<uint64_t>(module_base) : image_base;
    allow_parallel = !is_live_relocated;

    std::vector<IMAGE_SECTION_HEADER> secs(num_secs);
    if (!SafeCopyBytes(module_base + sec_offset, secs.data(), num_secs * sizeof(IMAGE_SECTION_HEADER))) {
        return false;
    }

    all_sections.reserve(secs.size());
    for (const auto& s : secs) {
        PeSection ps{};
        std::memcpy(ps.name, s.Name, 8);
        ps.name[8] = '\0';
        ps.va = s.VirtualAddress;
        ps.vsize = s.Misc.VirtualSize;
        ps.raw_size = s.SizeOfRawData;
        ps.characteristics = s.Characteristics;
        if (ps.va == 0 || ps.va >= size_of_image) continue;
        const uint32_t max_span = size_of_image - ps.va;
        if (ps.vsize > max_span) ps.vsize = max_span;
        if (ps.raw_size > max_span) ps.raw_size = max_span;
        ps.ptr = reinterpret_cast<const uint8_t*>(base + ps.va);

        all_sections.push_back(ps);

        if (std::strcmp(ps.name, ".text") == 0) text = ps;
        else if (std::strcmp(ps.name, ".rdata") == 0) rdata = ps;
        else if (std::strcmp(ps.name, ".data") == 0) data = ps;
        else if (std::strcmp(ps.name, ".pdata") == 0) pdata = ps;
    }

    if (!text.ptr) {
        uint32_t best_span = 0;
        for (const auto& ps : all_sections) {
            if ((ps.characteristics & IMAGE_SCN_MEM_EXECUTE) != 0 && ps.SpanSize() > best_span) {
                best_span = ps.SpanSize();
                text = ps;
            }
        }
    }
    if (!data.ptr) {
        uint32_t best_span = 0;
        for (const auto& ps : all_sections) {
            if ((ps.characteristics & IMAGE_SCN_MEM_WRITE) != 0 &&
                (ps.characteristics & IMAGE_SCN_MEM_EXECUTE) == 0 &&
                !IsSpecialNonDataSection(ps.name) &&
                ps.SpanSize() > best_span) {
                best_span = ps.SpanSize();
                data = ps;
            }
        }
        if (!data.ptr) {
            for (const auto& ps : all_sections) {
                if ((ps.characteristics & IMAGE_SCN_MEM_WRITE) != 0 &&
                    !IsSpecialNonDataSection(ps.name) &&
                    ps.SpanSize() > best_span) {
                    best_span = ps.SpanSize();
                    data = ps;
                }
            }
        }
    }
    if (!rdata.ptr) {
        uint32_t best_span = 0;
        for (const auto& ps : all_sections) {
            if ((ps.characteristics & IMAGE_SCN_MEM_READ) != 0 &&
                (ps.characteristics & IMAGE_SCN_MEM_WRITE) == 0 &&
                (ps.characteristics & IMAGE_SCN_MEM_EXECUTE) == 0 &&
                !IsSpecialNonDataSection(ps.name) &&
                ps.SpanSize() > best_span) {
                best_span = ps.SpanSize();
                rdata = ps;
            }
        }
        if (!rdata.ptr) {
            for (const auto& ps : all_sections) {
                if ((ps.characteristics & IMAGE_SCN_MEM_READ) != 0 &&
                    !IsSpecialNonDataSection(ps.name) &&
                    ps.va != text.va && ps.va != data.va &&
                    ps.SpanSize() > best_span) {
                    best_span = ps.SpanSize();
                    rdata = ps;
                }
            }
        }
        if (!rdata.ptr) {
            for (const auto& ps : all_sections) {
                if ((ps.characteristics & IMAGE_SCN_MEM_READ) != 0 &&
                    !IsSpecialNonDataSection(ps.name) &&
                    ps.SpanSize() > best_span) {
                    best_span = ps.SpanSize();
                    rdata = ps;
                }
            }
        }
    }
    if (!pdata.ptr && exc_dir_rva != 0 && exc_dir_sz >= 12u && exc_dir_rva < size_of_image) {
        const uint32_t max_span = size_of_image - exc_dir_rva;
        const uint32_t span = (exc_dir_sz < max_span) ? exc_dir_sz : max_span;
        pdata.ptr = reinterpret_cast<const uint8_t*>(base + exc_dir_rva);
        pdata.va = exc_dir_rva;
        pdata.vsize = span;
        pdata.raw_size = span;
        pdata.characteristics = IMAGE_SCN_MEM_READ;
        std::memcpy(pdata.name, ".pdata", 7);
    }

    if (!text.ptr || !rdata.ptr || !data.ptr || !pdata.ptr) return false;

    const uint32_t pspan = pdata.SpanSize();
    const size_t max_entries = pspan / 12u;
    pdata_fns.reserve(max_entries);
    for (size_t i = 0; i < max_entries; ++i) {
        uint32_t b = 0, e = 0;
        std::memcpy(&b, pdata.ptr + i * 12u, 4);
        std::memcpy(&e, pdata.ptr + i * 12u + 4, 4);
        if (b == 0 && e == 0) break;
        if (e > b && text.ContainsRva(b, 1)) {
            pdata_fns.push_back({b, e});
        }
    }
    if (pdata_fns.empty()) return false;

    bool sorted = true;
    for (size_t i = 1; i < pdata_fns.size(); ++i) {
        if (pdata_fns[i].begin_rva < pdata_fns[i - 1].begin_rva) {
            sorted = false;
            break;
        }
    }
    if (!sorted) {
        std::sort(pdata_fns.begin(), pdata_fns.end(), [](const RuntimeFn& a, const RuntimeFn& b) {
            return a.begin_rva < b.begin_rva;
        });
    }

    valid = true;
    return true;
}

bool PeView::LookupFunction(uint32_t rva, uint32_t& out_begin, uint32_t& out_end) const {
    if (pdata_fns.empty()) return false;
    auto it = std::upper_bound(
        pdata_fns.begin(), pdata_fns.end(), rva,
        [](uint32_t val, const RuntimeFn& fn) { return val < fn.begin_rva; });
    if (it == pdata_fns.begin()) return false;
    --it;
    if (rva >= it->begin_rva && rva < it->end_rva) {
        out_begin = it->begin_rva;
        out_end = it->end_rva;
        return true;
    }
    return false;
}

const uint8_t* PeView::RvaToPtr(uint32_t rva, size_t min_bytes) const {
    if (!valid || min_bytes == 0) return nullptr;
    if (static_cast<uint64_t>(rva) + min_bytes > size_of_image) return nullptr;
    return reinterpret_cast<const uint8_t*>(base + rva);
}

bool PeView::ReadU32(uint32_t rva, uint32_t& out) const {
    const uint8_t* p = RvaToPtr(rva, 4);
    if (!p) return false;
    std::memcpy(&out, p, 4);
    return true;
}

bool PeView::ReadU64(uint32_t rva, uint64_t& out) const {
    const uint8_t* p = RvaToPtr(rva, 8);
    if (!p) return false;
    std::memcpy(&out, p, 8);
    return true;
}

bool PeView::ReadPtrRva(uint32_t rva, uint32_t& out_target_rva) const {
    uint64_t q = 0;
    if (!ReadU64(rva, q)) return false;
    if (q < ptr_base) return false;
    const uint64_t rel = q - ptr_base;
    if (rel >= size_of_image) return false;
    out_target_rva = static_cast<uint32_t>(rel);
    return true;
}

uint32_t PeView::ResolveIatSlot(const char* dll_name_ci, const char* func_name) const {
    if (!valid || !dll_name_ci || !func_name || import_dir_rva == 0) return 0;
    uint32_t desc_rva = import_dir_rva;
    for (size_t guard = 0; guard < 1024; ++guard, desc_rva += sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
        const auto* desc = reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(
            RvaToPtr(desc_rva, sizeof(IMAGE_IMPORT_DESCRIPTOR)));
        if (!desc) break;
        if (desc->Name == 0 && desc->FirstThunk == 0) break;
        const char* dll = reinterpret_cast<const char*>(RvaToPtr(desc->Name, 1));
        if (!dll) continue;
        if (_stricmp(dll, dll_name_ci) != 0) continue;

        const uint32_t ilt_rva = (desc->OriginalFirstThunk != 0) ? desc->OriginalFirstThunk : desc->FirstThunk;
        const uint32_t iat_rva = desc->FirstThunk;
        if (ilt_rva == 0 || iat_rva == 0) continue;

        for (uint32_t idx = 0; idx < 16384; ++idx) {
            uint64_t thunk = 0;
            if (!ReadU64(ilt_rva + idx * 8u, thunk) || thunk == 0) break;
            if ((thunk & IMAGE_ORDINAL_FLAG64) != 0) continue;
            const uint32_t ibn_rva = static_cast<uint32_t>(thunk & 0x7FFFFFFFULL);
            const char* imp_name = reinterpret_cast<const char*>(RvaToPtr(ibn_rva + 2u, 1));
            if (imp_name && std::strcmp(imp_name, func_name) == 0) {
                return iat_rva + idx * 8u;
            }
        }
    }
    return 0;
}

uint32_t PeView::FindUniqueStringRdata(const char* str, size_t len_with_nul) const {
    if (!valid || !str || len_with_nul == 0 || !rdata.ptr) return 0;
    const uint32_t span = rdata.SpanSize();
    if (len_with_nul > span) return 0;

    const uint8_t first = static_cast<uint8_t>(str[0]);
    const uint8_t* p = rdata.ptr;
    const uint8_t* end = rdata.ptr + (span - len_with_nul + 1);
    uint32_t found_rva = 0;

    while (p < end) {
        const auto* hit = static_cast<const uint8_t*>(
            std::memchr(p, first, static_cast<size_t>(end - p)));
        if (!hit) break;
        if (std::memcmp(hit, str, len_with_nul) == 0) {
            if (found_rva != 0) return 0;
            found_rva = rdata.va + static_cast<uint32_t>(hit - rdata.ptr);
        }
        p = hit + 1;
    }
    return found_rva;
}

void MultiAobScanner::Clear() { patterns_.clear(); }
void MultiAobScanner::Reserve(size_t n) { patterns_.reserve(n); }

void MultiAobScanner::AddPattern(uint32_t id, const uint8_t* bytes, const uint8_t* mask, uint16_t len) {
    AobPattern p{};
    p.id = id;
    p.bytes = bytes;
    p.mask = mask;
    p.len = len;
    ComputeBestAnchor(mask, len, p.anchor_off, p.anchor_len);
    patterns_.push_back(p);
}

size_t MultiAobScanner::ScanEntryPatterns(const PeView& pe, std::vector<AobHitList>& out_hits) const {
    out_hits.clear();
    out_hits.resize(patterns_.size());
    for (size_t i = 0; i < patterns_.size(); ++i) {
        out_hits[i].id = patterns_[i].id;
    }
    if (!pe.valid || patterns_.empty()) return 0;

    static constexpr uint32_t kNil = 0xFFFFFFFFu;
    const size_t pat_count = patterns_.size();
    std::vector<uint32_t> head(65536, kNil);
    std::vector<uint32_t> next(pat_count, kNil);
    std::vector<uint32_t> fallback_idx;

    for (uint32_t i = 0; i < static_cast<uint32_t>(pat_count); ++i) {
        const auto& p = patterns_[i];
        if (p.len >= 2 && p.mask[0] != 0 && p.mask[1] != 0) {
            const uint16_t key = static_cast<uint16_t>(p.bytes[0] | (static_cast<uint16_t>(p.bytes[1]) << 8));
            next[i] = head[key];
            head[key] = i;
        } else {
            fallback_idx.push_back(i);
        }
    }

    const uint8_t* t_ptr = pe.text.ptr;
    const uint32_t t_va  = pe.text.va;
    const uint32_t t_len = pe.text.SpanSize();

    auto scan_range = [&](size_t beg, size_t end, std::vector<AobHitList>& dst) {
        for (size_t fi = beg; fi < end; ++fi) {
            const auto& fn = pe.pdata_fns[fi];
            if (fn.begin_rva < t_va) continue;
            const uint32_t off = fn.begin_rva - t_va;
            if (off + 2u > t_len) continue;

            const uint16_t key = static_cast<uint16_t>(t_ptr[off] | (static_cast<uint16_t>(t_ptr[off + 1]) << 8));
            for (uint32_t idx = head[key]; idx != kNil; idx = next[idx]) {
                const auto& p = patterns_[idx];
                if (off + p.len <= t_len && MatchAobAt(t_ptr + off, p.bytes, p.mask, p.len)) {
                    RecordHit(dst[idx], fn.begin_rva);
                }
            }
            for (uint32_t idx : fallback_idx) {
                const auto& p = patterns_[idx];
                if (off + p.len <= t_len && MatchAobAt(t_ptr + off, p.bytes, p.mask, p.len)) {
                    RecordHit(dst[idx], fn.begin_rva);
                }
            }
        }
    };

    const size_t fn_count = pe.pdata_fns.size();
    unsigned num_threads = 1u;
    if (fn_count >= 4096u && pat_count >= 8u) {
        num_threads = CalcWorkerCount(pe, 8u);
    }

    if (num_threads <= 1u) {
        scan_range(0, fn_count, out_hits);
    } else {
        std::vector<std::vector<AobHitList>> local_hits(num_threads - 1u);
        for (auto& lh : local_hits) {
            lh.resize(pat_count);
        }
        std::vector<std::thread> workers;
        workers.reserve(num_threads - 1u);
        for (unsigned t = 1u; t < num_threads; ++t) {
            const size_t beg = (fn_count * static_cast<size_t>(t)) / static_cast<size_t>(num_threads);
            const size_t end = (fn_count * static_cast<size_t>(t + 1u)) / static_cast<size_t>(num_threads);
            workers.emplace_back([&, beg, end, slot = t - 1u]() {
                scan_range(beg, end, local_hits[slot]);
            });
        }
        const size_t main_end = fn_count / static_cast<size_t>(num_threads);
        scan_range(0, main_end, out_hits);

        for (auto& w : workers) {
            w.join();
        }
        for (unsigned t = 1u; t < num_threads; ++t) {
            const auto& lh = local_hits[t - 1u];
            for (size_t i = 0; i < pat_count; ++i) {
                MergeHitList(out_hits[i], lh[i]);
            }
        }
    }

    size_t leaf_count = 0;
    for (size_t i = 0; i < pat_count; ++i) {
        if (out_hits[i].hit_count != 0) continue;
        ++leaf_count;
        ScanTextLinear(pe, patterns_[i], [&](uint32_t rva) {
            RecordHit(out_hits[i], rva);
            return out_hits[i].hit_count <= 1;
        });
    }
    return leaf_count;
}

void MultiAobScanner::ScanBodyPatterns(const PeView& pe, std::vector<AobHitList>& out_hits) const {
    out_hits.clear();
    const size_t pat_count = patterns_.size();
    out_hits.resize(pat_count);
    for (size_t i = 0; i < pat_count; ++i) {
        out_hits[i].id = patterns_[i].id;
    }
    if (!pe.valid || pat_count == 0 || !pe.text.ptr) return;

    const uint8_t* t_ptr = pe.text.ptr;
    const uint32_t t_va  = pe.text.va;
    const uint32_t t_len = pe.text.SpanSize();
    if (t_len == 0) return;

    static constexpr uint32_t kNil = 0xFFFFFFFFu;
    std::vector<uint32_t> head(65536, kNil);
    std::vector<uint32_t> next(pat_count, kNil);
    std::array<uint64_t, 1024> occ{};
    std::vector<uint16_t> anchor_pos(pat_count, 0);
    std::vector<uint16_t> rare_off(pat_count, 0);
    std::vector<uint8_t>  rare_byte(pat_count, 0);
    std::vector<uint32_t> fallback_idx;

    uint32_t max_pat_len = 0;
    size_t bucketed_count = 0;
    for (uint32_t i = 0; i < static_cast<uint32_t>(pat_count); ++i) {
        const auto& p = patterns_[i];
        if (p.len == 0 || p.anchor_len == 0 || p.len > t_len) continue;
        if (p.len >= 2 && p.mask[0] != 0 && p.mask[1] != 0) {
            anchor_pos[i] = 0;
        } else if (p.anchor_len >= 2 && static_cast<uint32_t>(p.anchor_off) + 2u <= p.len) {
            anchor_pos[i] = p.anchor_off;
        } else {
            fallback_idx.push_back(i);
            continue;
        }

        const uint16_t aoff = anchor_pos[i];
        const uint16_t key = static_cast<uint16_t>(
            p.bytes[aoff] | (static_cast<uint16_t>(p.bytes[aoff + 1u]) << 8));
        next[i] = head[key];
        head[key] = i;
        occ[key >> 6] |= (1ULL << (key & 63u));

        size_t r1 = 0, r2 = 0;
        PickRareProbeOffsets(p.bytes, p.mask, p.len, r1, r2);
        rare_off[i]  = static_cast<uint16_t>(r1);
        rare_byte[i] = p.bytes[r1];

        if (p.len > max_pat_len) max_pat_len = p.len;
        ++bucketed_count;
    }

    if (bucketed_count > 0 && t_len >= 2u) {
        static constexpr uint32_t kChunkSize = 4u * 1024u * 1024u;
        const size_t num_chunks = (static_cast<size_t>(t_len) + kChunkSize - 1u) / kChunkSize;
        const unsigned num_threads = (num_chunks > 1u) ? CalcWorkerCount(pe, num_chunks) : 1u;

        std::vector<std::vector<std::pair<uint32_t, uint32_t>>> chunk_hits(num_chunks);
        std::atomic<size_t> next_chunk{0};

        auto worker_fn = [&]() {
            std::vector<uint8_t>  chunk_sat(pat_count, 0);
            std::vector<uint16_t> chunk_cnt(pat_count, 0);
            std::vector<uint32_t> chunk_fn0(pat_count, 0);
            for (;;) {
                const size_t c = next_chunk.fetch_add(1u, std::memory_order_relaxed);
                if (c >= num_chunks) break;

                std::fill(chunk_sat.begin(), chunk_sat.end(), static_cast<uint8_t>(0));
                std::fill(chunk_cnt.begin(), chunk_cnt.end(), static_cast<uint16_t>(0));
                std::fill(chunk_fn0.begin(), chunk_fn0.end(), 0u);

                const uint32_t chunk_beg = static_cast<uint32_t>(c * kChunkSize);
                const uint32_t chunk_end = (static_cast<uint64_t>(chunk_beg) + kChunkSize < t_len)
                                               ? (chunk_beg + kChunkSize)
                                               : t_len;
                // Overlap adjacent chunk by max_pat_len bytes so cross-boundary anchors are never missed.
                const uint32_t scan_end = (static_cast<uint64_t>(chunk_end) + max_pat_len < t_len)
                                              ? (chunk_end + max_pat_len)
                                              : t_len;

                auto& local_out = chunk_hits[c];
                for (uint32_t pos = chunk_beg; pos + 1u < scan_end; ++pos) {
                    const uint16_t key = static_cast<uint16_t>(
                        t_ptr[pos] | (static_cast<uint16_t>(t_ptr[pos + 1u]) << 8));
                    if ((occ[key >> 6] & (1ULL << (key & 63u))) == 0) continue;

                    for (uint32_t idx = head[key]; idx != kNil; idx = next[idx]) {
                        if (chunk_sat[idx]) continue;
                        const uint32_t aoff = anchor_pos[idx];
                        if (pos < aoff) continue;
                        const uint32_t cand_off = pos - aoff;
                        if (cand_off < chunk_beg || cand_off >= chunk_end) continue;
                        const auto& p = patterns_[idx];
                        if (cand_off + p.len > t_len) continue;
                        if (t_ptr[cand_off + rare_off[idx]] != rare_byte[idx]) continue;
                        if (!MatchAobAt(t_ptr + cand_off, p.bytes, p.mask, p.len)) continue;

                        const uint32_t hit_rva = t_va + cand_off;
                        local_out.emplace_back(idx, hit_rva);
                        if (chunk_cnt[idx] < 65535u) ++chunk_cnt[idx];
                        if (chunk_cnt[idx] >= 4u) {
                            uint32_t fb = 0, fe = 0;
                            if (pe.LookupFunction(hit_rva, fb, fe)) {
                                if (chunk_fn0[idx] == 0u) {
                                    chunk_fn0[idx] = fb;
                                } else if (chunk_fn0[idx] != fb) {
                                    chunk_sat[idx] = 1u;
                                }
                            }
                        }
                    }
                }
            }
        };

        if (num_threads <= 1u) {
            worker_fn();
        } else {
            std::vector<std::thread> workers;
            workers.reserve(num_threads - 1u);
            for (unsigned t = 1u; t < num_threads; ++t) {
                workers.emplace_back(worker_fn);
            }
            worker_fn();
            for (auto& w : workers) {
                w.join();
            }
        }

        std::vector<std::vector<uint32_t>> merged(pat_count);
        for (size_t c = 0; c < num_chunks; ++c) {
            for (const auto& kv : chunk_hits[c]) {
                merged[kv.first].push_back(kv.second);
            }
        }
        for (size_t i = 0; i < pat_count; ++i) {
            auto& rvas = merged[i];
            if (rvas.empty()) continue;
            if (rvas.size() > 1u) {
                std::sort(rvas.begin(), rvas.end());
                rvas.erase(std::unique(rvas.begin(), rvas.end()), rvas.end());
            }
            for (uint32_t hit_rva : rvas) {
                uint32_t fn_beg = 0, fn_end = 0;
                if (pe.LookupFunction(hit_rva, fn_beg, fn_end)) {
                    RecordHit(out_hits[i], fn_beg);
                    if (out_hits[i].hit_count >= 2u) break;
                }
            }
        }
    }

    for (uint32_t idx : fallback_idx) {
        ScanTextLinear(pe, patterns_[idx], [&](uint32_t hit_rva) {
            uint32_t fn_beg = 0, fn_end = 0;
            if (pe.LookupFunction(hit_rva, fn_beg, fn_end)) {
                RecordHit(out_hits[idx], fn_beg);
                return out_hits[idx].hit_count <= 1u;
            }
            return true;
        });
    }
}

size_t ScanScopedAob(const PeView& pe,
                     uint32_t fn_begin,
                     uint32_t fn_end,
                     const uint8_t* pat,
                     const uint8_t* mask,
                     size_t pat_len,
                     uint32_t* out_hits,
                     size_t max_hits) {
    if (!pe.valid || !pat || !mask || pat_len == 0 || fn_end <= fn_begin) return 0;
    if (!pe.text.ContainsRva(fn_begin, fn_end - fn_begin)) return 0;
    if (fn_end - fn_begin < pat_len) return 0;

    uint8_t aoff = 0, alen = 0;
    ComputeBestAnchor(mask, pat_len, aoff, alen);
    if (alen == 0) return 0;

    const uint8_t* t_ptr = pe.text.ptr;
    const uint32_t t_va  = pe.text.va;
    const uint8_t* lo    = t_ptr + (fn_begin - t_va);
    const uint8_t* hi    = t_ptr + (fn_end - t_va);

    const uint8_t* anc = pat + aoff;
    const uint8_t  a0  = anc[0];
    const uint8_t* cur = lo + aoff;
    const uint8_t* end = hi - pat_len + aoff + 1;

    size_t count = 0;
    while (cur < end) {
        const auto* hit = static_cast<const uint8_t*>(
            std::memchr(cur, a0, static_cast<size_t>(end - cur)));
        if (!hit) break;
        if (alen == 1 || std::memcmp(hit, anc, alen) == 0) {
            const uint8_t* cand = hit - aoff;
            if (MatchAobAt(cand, pat, mask, pat_len)) {
                if (count < max_hits && out_hits) {
                    out_hits[count] = t_va + static_cast<uint32_t>(cand - t_ptr);
                }
                ++count;
                if (count > max_hits) break;
            }
        }
        cur = hit + 1;
    }
    return count;
}

void ReversePtrScanner::BatchFindQwords(const PeView& pe,
                                        const PeSection& sec,
                                        const uint64_t* needles,
                                        size_t needle_count,
                                        std::vector<std::vector<uint32_t>>& out_hits) {
    out_hits.clear();
    out_hits.resize(needle_count);
    if (!pe.valid || !sec.ptr || sec.SpanSize() < 8 || !needles || needle_count == 0) return;

    size_t cap = 64;
    while (cap < needle_count * 4) cap <<= 1;
    const size_t mask = cap - 1;

    struct Slot {
        uint64_t key;
        uint32_t head_idx;
    };
    static constexpr uint32_t kEmpty = 0xFFFFFFFFu;
    std::vector<Slot> tbl(cap, {0, kEmpty});
    std::vector<uint32_t> dup_next(needle_count, kEmpty);

    auto hash64 = [](uint64_t x) -> size_t {
        x ^= x >> 33;
        x *= 0xff51afd7ed558ccdULL;
        x ^= x >> 33;
        return static_cast<size_t>(x);
    };

    uint64_t min_needle = ~0ULL;
    uint64_t max_needle = 0ULL;
    for (uint32_t i = 0; i < static_cast<uint32_t>(needle_count); ++i) {
        const uint64_t k = needles[i];
        if (k == 0) continue;
        if (k < min_needle) min_needle = k;
        if (k > max_needle) max_needle = k;
        size_t pos = hash64(k) & mask;
        while (tbl[pos].head_idx != kEmpty && tbl[pos].key != k) {
            pos = (pos + 1) & mask;
        }
        if (tbl[pos].head_idx == kEmpty) {
            tbl[pos].key = k;
            tbl[pos].head_idx = i;
        } else {
            dup_next[i] = tbl[pos].head_idx;
            tbl[pos].head_idx = i;
        }
    }
    if (min_needle > max_needle) return;

    const size_t qcount = sec.SpanSize() / 8u;
    const auto* qptr = reinterpret_cast<const uint64_t*>(sec.ptr);

    for (size_t i = 0; i < qcount; ++i) {
        const uint64_t v = qptr[i];
        if (v < min_needle || v > max_needle) continue;
        size_t pos = hash64(v) & mask;
        while (tbl[pos].head_idx != kEmpty) {
            if (tbl[pos].key == v) {
                const uint32_t rva = sec.va + static_cast<uint32_t>(i * 8u);
                for (uint32_t idx = tbl[pos].head_idx; idx != kEmpty; idx = dup_next[idx]) {
                    if (out_hits[idx].size() < 16) out_hits[idx].push_back(rva);
                }
                break;
            }
            pos = (pos + 1) & mask;
        }
    }
}

void BatchFindRipXrefs(const PeView& pe,
                       const uint32_t* target_rvas,
                       size_t target_count,
                       std::vector<std::vector<RipXrefHit>>& out_hits) {
    out_hits.clear();
    out_hits.resize(target_count);
    if (!pe.valid || !pe.text.ptr || pe.text.SpanSize() < 5u || !target_rvas || target_count == 0) {
        return;
    }

    static constexpr uint32_t kNil = 0xFFFFFFFFu;
    std::unordered_map<uint32_t, uint32_t> target_head;
    target_head.reserve(target_count * 2u);
    std::vector<uint32_t> dup_next(target_count, kNil);

    uint32_t min_target = 0xFFFFFFFFu;
    uint32_t max_target = 0u;
    for (uint32_t i = 0; i < static_cast<uint32_t>(target_count); ++i) {
        const uint32_t r = target_rvas[i];
        if (r == 0u) continue;
        if (r < min_target) min_target = r;
        if (r > max_target) max_target = r;
        auto [it, inserted] = target_head.emplace(r, i);
        if (!inserted) {
            dup_next[i] = it->second;
            it->second = i;
        }
    }
    if (min_target > max_target) return;

    const uint8_t* t_ptr = pe.text.ptr;
    const uint32_t t_va  = pe.text.va;
    const uint32_t t_len = pe.text.SpanSize();
    const uint32_t scan_limit = t_len - 4u;

    static constexpr uint32_t kChunkSize = 4u * 1024u * 1024u;
    const size_t num_chunks = (static_cast<size_t>(scan_limit) + kChunkSize - 1u) / kChunkSize;
    const unsigned num_threads = (num_chunks > 1u) ? CalcWorkerCount(pe, num_chunks) : 1u;

    std::vector<std::vector<std::pair<uint32_t, RipXrefHit>>> chunk_hits(num_chunks);
    std::atomic<size_t> next_chunk{0};

    const int64_t min_tgt_s64 = static_cast<int64_t>(min_target);
    const int64_t max_tgt_s64 = static_cast<int64_t>(max_target);

    auto worker_fn = [&]() {
        static constexpr int64_t kImmOffsets[4] = {0, 1, 2, 4};
        for (;;) {
            const size_t c = next_chunk.fetch_add(1u, std::memory_order_relaxed);
            if (c >= num_chunks) break;

            const uint32_t chunk_beg = static_cast<uint32_t>(c * kChunkSize);
            const uint32_t chunk_end = (static_cast<uint64_t>(chunk_beg) + kChunkSize < scan_limit)
                                           ? (chunk_beg + kChunkSize)
                                           : scan_limit;
            auto& local_out = chunk_hits[c];

            for (uint32_t pos = chunk_beg; pos < chunk_end; ++pos) {
                const uint8_t b = t_ptr[pos];
                if ((b & 0xFEu) == 0xE8u) {
                    const int32_t rel = sig_x64::ReadS32(t_ptr + pos + 1u);
                    const int64_t tgt = static_cast<int64_t>(t_va + pos + 5u) + rel;
                    if (tgt < min_tgt_s64 || tgt > max_tgt_s64) continue;
                    const auto it = target_head.find(static_cast<uint32_t>(tgt));
                    if (it == target_head.end()) continue;
                    RipXrefHit hit{};
                    if (VerifyRipXref(pe, t_ptr, t_va, t_len, pos, true, static_cast<uint32_t>(tgt), hit)) {
                        local_out.emplace_back(it->second, hit);
                    }
                } else if ((b & 0xC7u) == 0x05u && pos >= 1u) {
                    const int32_t disp = sig_x64::ReadS32(t_ptr + pos + 1u);
                    const int64_t base_tgt = static_cast<int64_t>(t_va + pos + 5u) + disp;
                    if (base_tgt + 4 < min_tgt_s64 || base_tgt > max_tgt_s64) continue;

                    const uint8_t op = t_ptr[pos - 1u];
                    const uint8_t reg = static_cast<uint8_t>((b >> 3) & 7u);
                    uint8_t imm_mask = 0;
                    if (op == 0xF6u) {
                        imm_mask = (reg <= 1u) ? 2u : 1u;
                    } else if (op == 0xF7u) {
                        imm_mask = (reg <= 1u) ? (4u | 8u) : 1u;
                    } else {
                        imm_mask = kMap0ModrmImmMask[op];
                    }
                    if ((pos >= 2u && (t_ptr[pos - 2u] == 0x0Fu ||
                                       (pos >= 3u && t_ptr[pos - 3u] == 0x0Fu &&
                                        (t_ptr[pos - 2u] == 0x38u || t_ptr[pos - 2u] == 0x3Au)))) ||
                        (pos >= 3u && t_ptr[pos - 3u] == 0xC5u) ||
                        (pos >= 4u && t_ptr[pos - 4u] == 0xC4u) ||
                        (pos >= 5u && t_ptr[pos - 5u] == 0x62u)) {
                        imm_mask |= 3u;
                    }
                    if (imm_mask == 0u) continue;

                    for (uint32_t bit = 0; bit < 4u; ++bit) {
                        if ((imm_mask & (1u << bit)) == 0u) continue;
                        const int64_t cand_tgt = base_tgt + kImmOffsets[bit];
                        if (cand_tgt < min_tgt_s64 || cand_tgt > max_tgt_s64) continue;
                        const auto it = target_head.find(static_cast<uint32_t>(cand_tgt));
                        if (it == target_head.end()) continue;
                        RipXrefHit hit{};
                        if (VerifyRipXref(pe, t_ptr, t_va, t_len, pos, false,
                                          static_cast<uint32_t>(cand_tgt), hit)) {
                            local_out.emplace_back(it->second, hit);
                            break;
                        }
                    }
                }
            }
        }
    };

    if (num_threads <= 1u) {
        worker_fn();
    } else {
        std::vector<std::thread> workers;
        workers.reserve(num_threads - 1u);
        for (unsigned t = 1u; t < num_threads; ++t) {
            workers.emplace_back(worker_fn);
        }
        worker_fn();
        for (auto& w : workers) {
            w.join();
        }
    }

    for (size_t c = 0; c < num_chunks; ++c) {
        for (const auto& kv : chunk_hits[c]) {
            for (uint32_t idx = kv.first; idx != kNil; idx = dup_next[idx]) {
                out_hits[idx].push_back(kv.second);
            }
        }
    }
    for (size_t i = 0; i < target_count; ++i) {
        auto& vec = out_hits[i];
        if (vec.size() <= 1u) continue;
        std::sort(vec.begin(), vec.end(), [](const RipXrefHit& a, const RipXrefHit& b) {
            return a.insn_rva < b.insn_rva;
        });
        vec.erase(std::unique(vec.begin(), vec.end(),
                              [](const RipXrefHit& a, const RipXrefHit& b) {
                                  return a.insn_rva == b.insn_rva && a.target_rva == b.target_rva;
                              }),
                  vec.end());
    }
}

bool RttiIndex::Build(const PeView& pe) {
    by_name_.clear();
    if (!pe.valid || !pe.rdata.ptr || pe.rdata.SpanSize() < 16) return false;

    const size_t qcount = pe.rdata.SpanSize() / 8u;
    const auto* qptr = reinterpret_cast<const uint64_t*>(pe.rdata.ptr);
    const uint64_t rdata_lo = pe.ptr_base + pe.rdata.va;
    const uint64_t rdata_hi = rdata_lo + pe.rdata.SpanSize();
    const uint64_t text_lo  = pe.ptr_base + pe.text.va;
    const uint64_t text_hi  = text_lo + pe.text.SpanSize();

    for (size_t i = 0; i + 1 < qcount; ++i) {
        const uint64_t col_va = qptr[i];
        if (col_va < rdata_lo || col_va >= rdata_hi || (rdata_hi - col_va) < 24u) continue;
        const uint64_t fn0_va = qptr[i + 1];
        if (fn0_va < text_lo || fn0_va >= text_hi) continue;

        const uint32_t col_rva = static_cast<uint32_t>(col_va - pe.ptr_base);
        const uint8_t* col_ptr = pe.rdata.ptr + (col_rva - pe.rdata.va);
        uint32_t sig = 0, p_td = 0, p_self = 0;
        std::memcpy(&sig, col_ptr + 0x00, 4);
        if (sig != 1u) continue;
        std::memcpy(&p_self, col_ptr + 0x14, 4);
        if (p_self != col_rva) continue;
        std::memcpy(&p_td, col_ptr + 0x0C, 4);
        if (p_td > 0xFFFFFFE0u) continue;
        const uint32_t td_name_rva = p_td + 0x10u;
        const PeSection* td_sec = nullptr;
        if (pe.data.ContainsRva(td_name_rva, 5)) {
            td_sec = &pe.data;
        } else if (pe.rdata.ContainsRva(td_name_rva, 5)) {
            td_sec = &pe.rdata;
        } else {
            continue;
        }
        const uint32_t td_off = td_name_rva - td_sec->va;
        const char* nm = reinterpret_cast<const char*>(td_sec->ptr + td_off);
        if (nm[0] != '.' || nm[1] != '?') continue;
        size_t max_n = static_cast<size_t>(td_sec->SpanSize() - td_off);
        if (max_n > 256) max_n = 256;
        size_t nlen = 0;
        while (nlen < max_n && nm[nlen] != '\0') ++nlen;
        if (nlen < 4 || nlen == max_n) continue;

        const uint32_t vtbl_rva = pe.rdata.va + static_cast<uint32_t>((i + 1) * 8u);
        by_name_[std::string(nm, nlen)].push_back(vtbl_rva);
    }
    return !by_name_.empty();
}

const std::vector<uint32_t>* RttiIndex::FindByMangledName(const std::string& mangled_name) const {
    auto it = by_name_.find(mangled_name);
    return (it != by_name_.end()) ? &it->second : nullptr;
}

bool RvaDiskCache::Load(const DiskCacheConfig& cfg,
                        uint32_t pe_timestamp,
                        uint32_t pe_size_of_image,
                        uint32_t pe_checksum,
                        uint64_t table_hash,
                        uint32_t expected_rva_count,
                        uint32_t expected_off_count,
                        uint32_t expected_extra_bytes,
                        std::vector<uint32_t>& out_rvas,
                        std::vector<uint32_t>& out_offs,
                        uint8_t* out_extra_blob) {
    if (!cfg.cache_dir || !cfg.cache_dir[0]) return false;
    if (expected_extra_bytes > 0 && !out_extra_blob) return false;
    static constexpr size_t kCachePathChars = 4096;
    std::vector<wchar_t> path(kCachePathChars, L'\0');
    BuildCacheFilePath(cfg.cache_dir, cfg.file_prefix, pe_timestamp, pe_size_of_image,
                       path.data(), path.size());

    HANDLE h = CreateFileW(path.data(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;

    LARGE_INTEGER fsz{};
    const size_t expected_bytes = sizeof(CacheHeader) +
                                  (static_cast<size_t>(expected_rva_count) + expected_off_count) * sizeof(uint32_t) +
                                  static_cast<size_t>(expected_extra_bytes);
    if (!GetFileSizeEx(h, &fsz) || static_cast<uint64_t>(fsz.QuadPart) != expected_bytes) {
        CloseHandle(h);
        return false;
    }

    std::vector<uint8_t> buf(expected_bytes);
    DWORD got = 0;
    const BOOL ok = ReadFile(h, buf.data(), static_cast<DWORD>(expected_bytes), &got, nullptr);
    CloseHandle(h);
    if (!ok || got != expected_bytes) return false;

    CacheHeader hdr{};
    std::memcpy(&hdr, buf.data(), sizeof(hdr));
    if (hdr.magic != cfg.magic || hdr.version != cfg.format_version ||
        hdr.pe_timestamp != pe_timestamp || hdr.pe_size_of_image != pe_size_of_image ||
        hdr.pe_checksum != pe_checksum || hdr.table_hash != table_hash ||
        hdr.rva_count != expected_rva_count || hdr.off_count != expected_off_count ||
        hdr.extra_bytes != expected_extra_bytes) {
        return false;
    }

    constexpr size_t kCrcStart = offsetof(CacheHeader, pe_timestamp);
    if (Crc32(buf.data() + kCrcStart, expected_bytes - kCrcStart) != hdr.crc32) return false;

    const uint8_t* payload = buf.data() + sizeof(CacheHeader);
    out_rvas.resize(expected_rva_count);
    out_offs.resize(expected_off_count);
    if (expected_rva_count > 0) {
        std::memcpy(out_rvas.data(), payload, expected_rva_count * sizeof(uint32_t));
    }
    const size_t off_byte_offset = static_cast<size_t>(expected_rva_count) * sizeof(uint32_t);
    if (expected_off_count > 0) {
        std::memcpy(out_offs.data(), payload + off_byte_offset,
                    expected_off_count * sizeof(uint32_t));
    }
    if (expected_extra_bytes > 0) {
        std::memcpy(out_extra_blob,
                    payload + off_byte_offset + static_cast<size_t>(expected_off_count) * sizeof(uint32_t),
                    expected_extra_bytes);
    }
    return true;
}

bool RvaDiskCache::Save(const DiskCacheConfig& cfg,
                        uint32_t pe_timestamp,
                        uint32_t pe_size_of_image,
                        uint32_t pe_checksum,
                        uint64_t table_hash,
                        const std::vector<uint32_t>& rvas,
                        const std::vector<uint32_t>& offs,
                        const uint8_t* extra_blob,
                        uint32_t extra_bytes) {
    if (!cfg.cache_dir || !cfg.cache_dir[0]) return false;
    if (extra_bytes > 0 && !extra_blob) return false;
    static constexpr size_t kCachePathChars = 4096;
    std::vector<wchar_t> final_path(kCachePathChars, L'\0');
    std::vector<wchar_t> tmp_path(kCachePathChars, L'\0');
    BuildCacheFilePath(cfg.cache_dir, cfg.file_prefix, pe_timestamp, pe_size_of_image,
                       final_path.data(), final_path.size());
    _snwprintf_s(tmp_path.data(), tmp_path.size(), _TRUNCATE, L"%s.%lu.%lu.tmp",
                 final_path.data(),
                 static_cast<unsigned long>(GetCurrentProcessId()),
                 static_cast<unsigned long>(GetCurrentThreadId()));

    const size_t payload_sz = (rvas.size() + offs.size()) * sizeof(uint32_t) + static_cast<size_t>(extra_bytes);
    std::vector<uint8_t> buf(sizeof(CacheHeader) + payload_sz);
    uint8_t* payload = buf.data() + sizeof(CacheHeader);
    if (!rvas.empty()) std::memcpy(payload, rvas.data(), rvas.size() * sizeof(uint32_t));
    const size_t off_byte_offset = rvas.size() * sizeof(uint32_t);
    if (!offs.empty()) std::memcpy(payload + off_byte_offset, offs.data(), offs.size() * sizeof(uint32_t));
    if (extra_bytes > 0) {
        std::memcpy(payload + off_byte_offset + offs.size() * sizeof(uint32_t), extra_blob, extra_bytes);
    }

    CacheHeader hdr{};
    hdr.magic = cfg.magic;
    hdr.version = cfg.format_version;
    hdr.pe_timestamp = pe_timestamp;
    hdr.pe_size_of_image = pe_size_of_image;
    hdr.pe_checksum = pe_checksum;
    hdr.table_hash = table_hash;
    hdr.rva_count = static_cast<uint32_t>(rvas.size());
    hdr.off_count = static_cast<uint32_t>(offs.size());
    hdr.extra_bytes = extra_bytes;
    hdr.reserved = 0u;
    std::memcpy(buf.data(), &hdr, sizeof(hdr));

    constexpr size_t kCrcStart = offsetof(CacheHeader, pe_timestamp);
    hdr.crc32 = Crc32(buf.data() + kCrcStart, buf.size() - kCrcStart);
    std::memcpy(buf.data() + offsetof(CacheHeader, crc32), &hdr.crc32, sizeof(hdr.crc32));

    HANDLE h = CreateFileW(tmp_path.data(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    const BOOL ok = WriteFile(h, buf.data(), static_cast<DWORD>(buf.size()), &written, nullptr);
    CloseHandle(h);
    if (!ok || written != buf.size()) {
        DeleteFileW(tmp_path.data());
        return false;
    }
    if (!MoveFileExW(tmp_path.data(), final_path.data(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DeleteFileW(tmp_path.data());
        return false;
    }
    return true;
}

}
