#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include "sig_engine.h"
#include "sig_internal.h"
#include "x64_len_dec.h"
#include <algorithm>
#include <array>
#include <atomic>
#include <cstring>
#include <cwchar>
#include <iterator>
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

inline bool IsSpecialNonDataSection(const char* name) noexcept {
    return std::strcmp(name, ".pdata") == 0 ||
           std::strcmp(name, ".rsrc") == 0 ||
           std::strcmp(name, ".reloc") == 0;
}

bool SafeProbeHeaders(uintptr_t base,
                      uint64_t& out_image_base,
                      uint32_t& out_size_of_image,
                      uint32_t& out_timestamp,
                      uint32_t& out_checksum,
                      uint32_t& out_import_rva,
                      uint32_t& out_import_sz,
                      uint32_t& out_delay_import_rva,
                      uint32_t& out_delay_import_sz,
                      uint32_t& out_exc_rva,
                      uint32_t& out_exc_sz,
                      uint32_t& out_sec_offset,
                      uint16_t& out_num_secs) {
    __try {
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
        if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
        if (dos->e_lfanew < static_cast<LONG>(sizeof(IMAGE_DOS_HEADER)) || dos->e_lfanew > 0x10000) return false;
        const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + static_cast<size_t>(dos->e_lfanew));
        if (nt->Signature != IMAGE_NT_SIGNATURE) return false;
        if (nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64) return false;
        if (nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return false;

        const size_t opt_sz = nt->FileHeader.SizeOfOptionalHeader;
        const size_t dd_off = offsetof(IMAGE_OPTIONAL_HEADER64, DataDirectory);
        if (opt_sz < dd_off) return false;

        out_image_base    = nt->OptionalHeader.ImageBase;
        out_size_of_image = nt->OptionalHeader.SizeOfImage;
        out_timestamp     = nt->FileHeader.TimeDateStamp;
        out_checksum      = nt->OptionalHeader.CheckSum;
        out_num_secs      = nt->FileHeader.NumberOfSections;
        out_sec_offset    = static_cast<uint32_t>(
            static_cast<size_t>(dos->e_lfanew) +
            offsetof(IMAGE_NT_HEADERS64, OptionalHeader) +
            opt_sz);

        auto has_dir = [&](uint32_t idx) noexcept -> bool {
            return nt->OptionalHeader.NumberOfRvaAndSizes > idx &&
                   opt_sz >= dd_off + (static_cast<size_t>(idx) + 1u) * sizeof(IMAGE_DATA_DIRECTORY);
        };
        if (has_dir(IMAGE_DIRECTORY_ENTRY_IMPORT)) {
            const auto& imp = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
            out_import_rva = imp.VirtualAddress;
            out_import_sz  = imp.Size;
        }
        if (has_dir(IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT)) {
            const auto& dimp = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT];
            out_delay_import_rva = dimp.VirtualAddress;
            out_delay_import_sz  = dimp.Size;
        }
        if (has_dir(IMAGE_DIRECTORY_ENTRY_EXCEPTION)) {
            const auto& exc = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
            out_exc_rva = exc.VirtualAddress;
            out_exc_sz  = exc.Size;
        }
        if (out_size_of_image < 0x1000u || out_num_secs == 0u || out_num_secs > 128u) return false;
        const uint64_t sec_end =
            static_cast<uint64_t>(out_sec_offset) +
            static_cast<uint64_t>(out_num_secs) * sizeof(IMAGE_SECTION_HEADER);
        return sec_end <= static_cast<uint64_t>(out_size_of_image);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

bool SafeReadBoundedStrEq(const PeView& pe,
                          uint32_t rva,
                          const char* target,
                          bool case_insensitive) noexcept {
    if (!target) return false;
    const size_t tlen = std::strlen(target);
    if (tlen > 4096u) return false;
    const uint8_t* ptr = pe.RvaToPtr(rva, tlen + 1u);
    if (!ptr) return false;

    uint8_t stack_buf[256];
    std::vector<uint8_t> heap_buf;
    uint8_t* buf = stack_buf;
    if (tlen + 1u > sizeof(stack_buf)) {
        try {
            heap_buf.resize(tlen + 1u);
            buf = heap_buf.data();
        } catch (...) {
            return false;
        }
    }
    if (!detail::SafeCopyBytesPod(reinterpret_cast<uintptr_t>(ptr), buf, tlen + 1u)) return false;
    if (buf[tlen] != 0u) return false;
    if (!case_insensitive) {
        return std::memcmp(buf, target, tlen) == 0;
    }
    for (size_t i = 0; i < tlen; ++i) {
        unsigned char a = buf[i];
        unsigned char b = static_cast<unsigned char>(target[i]);
        if (a >= 'A' && a <= 'Z') a = static_cast<unsigned char>(a + ('a' - 'A'));
        if (b >= 'A' && b <= 'Z') b = static_cast<unsigned char>(b + ('a' - 'A'));
        if (a != b) return false;
    }
    return true;
}

inline bool MatchAobAt(const uint8_t* buf, const uint8_t* pat, const uint8_t* msk, size_t len) {
    if (!buf || !pat || len == 0) return false;
    if (!msk) {
        return std::memcmp(buf, pat, len) == 0;
    }
    for (size_t i = 0; i < len; ++i) {
        if (msk[i] && buf[i] != pat[i]) return false;
    }
    return true;
}

inline uint8_t X64ByteCommonness(uint8_t b) {
    switch (b) {
        case 0x00: return 100;
        case 0x48: return 98;
        case 0xFF: case 0xCC: case 0x8B: case 0x89: case 0x24: return 88;
        case 0x4C: case 0x8D: case 0x83: case 0x0F: case 0xE8: case 0xE9: case 0x44: case 0x5C: return 80;
        case 0x84: case 0x85: case 0x90: case 0x49: case 0x41: case 0x40: return 72;
        case 0x74: case 0x75: case 0xC3: case 0x01: case 0x08: case 0x10: case 0x18: case 0x20:
        case 0x57: case 0x56: case 0x53: case 0x55: case 0x33: case 0xC0: case 0xC1: case 0xC9:
        case 0x04: case 0x05: case 0x45: case 0xC7: return 55;
        default: return 10;
    }
}

inline uint16_t X64PairCommonness(uint8_t b0, uint8_t b1) noexcept {
    uint16_t score = static_cast<uint16_t>(X64ByteCommonness(b0)) +
                     static_cast<uint16_t>(X64ByteCommonness(b1));
    if (b0 == 0x00u && b1 == 0x00u) return static_cast<uint16_t>(score + 120u);
    if (b0 == 0xCCu && b1 == 0xCCu) return static_cast<uint16_t>(score + 120u);
    if (b0 == 0xFFu && b1 == 0xFFu) return static_cast<uint16_t>(score + 100u);
    if (b0 == 0x90u && b1 == 0x90u) return static_cast<uint16_t>(score + 100u);
    if (b0 == 0x48u && (b1 == 0x8Bu || b1 == 0x89u || b1 == 0x8Du || b1 == 0x83u ||
                        b1 == 0x85u || b1 == 0xC7u || b1 == 0x05u || b1 == 0x81u)) {
        return static_cast<uint16_t>(score + 100u);
    }
    if ((b0 == 0x4Cu || b0 == 0x49u || b0 == 0x44u) &&
        (b1 == 0x8Bu || b1 == 0x89u || b1 == 0x8Du || b1 == 0x83u || b1 == 0x24u)) {
        return static_cast<uint16_t>(score + 80u);
    }
    if (b0 == 0x0Fu && (b1 == 0x84u || b1 == 0x85u || b1 == 0x1Fu || b1 == 0xB6u ||
                        b1 == 0x28u || b1 == 0x29u || b1 == 0x10u || b1 == 0x11u)) {
        return static_cast<uint16_t>(score + 80u);
    }
    if ((b0 == 0x44u || b0 == 0x4Cu || b0 == 0x54u || b0 == 0x5Cu || b0 == 0x74u) && b1 == 0x24u) {
        return static_cast<uint16_t>(score + 70u);
    }
    if ((b0 == 0x8Bu || b0 == 0x89u || b0 == 0x8Du) &&
        (b1 == 0x44u || b1 == 0x4Cu || b1 == 0x54u || b1 == 0x5Cu || b1 == 0x45u ||
         b1 == 0x4Du || b1 == 0x74u || b1 == 0x7Cu || b1 == 0x05u || b1 == 0x0Du || b1 == 0x15u)) {
        return static_cast<uint16_t>(score + 60u);
    }
    if ((b0 == 0x33u || b0 == 0x85u) &&
        (b1 == 0xC0u || b1 == 0xC9u || b1 == 0xD2u || b1 == 0xDBu || b1 == 0xFFu)) {
        return static_cast<uint16_t>(score + 60u);
    }
    if ((b0 == 0xF3u || b0 == 0xF2u || b0 == 0x66u) && b1 == 0x0Fu) {
        return static_cast<uint16_t>(score + 50u);
    }
    return score;
}

const uint16_t* SampleTextBigramFreq(const uint8_t* ptr,
                                     uint32_t len,
                                     size_t pat_count,
                                     std::vector<uint16_t>& storage) {
    if (!ptr || pat_count < 4u || len < 65536u) return nullptr;
    storage.assign(65536u, 0u);
    uint16_t* const fdst = storage.data();
    static constexpr uint32_t kSampleWindows = 64u;
    static constexpr uint32_t kWindowBytes   = 4096u;
    if (len <= kSampleWindows * kWindowBytes) {
        for (uint32_t j = 0u; j + 1u < len; ++j) {
            const uint16_t k = static_cast<uint16_t>(
                ptr[j] | (static_cast<uint16_t>(ptr[j + 1u]) << 8));
            uint16_t& c = fdst[k];
            c = static_cast<uint16_t>(c + (c != 0xFFFFu));
        }
    } else {
        const uint32_t stride = (len - kWindowBytes) / (kSampleWindows - 1u);
        for (uint32_t w = 0u; w < kSampleWindows; ++w) {
            const uint8_t* const wp = ptr + static_cast<size_t>(w) * stride;
            for (uint32_t j = 0u; j + 1u < kWindowBytes; ++j) {
                const uint16_t k = static_cast<uint16_t>(
                    wp[j] | (static_cast<uint16_t>(wp[j + 1u]) << 8));
                uint16_t& c = fdst[k];
                c = static_cast<uint16_t>(c + (c != 0xFFFFu));
            }
        }
    }
    return fdst;
}

bool PickBest2ByteAnchor(const uint8_t* bytes,
                         const uint8_t* mask,
                         size_t len,
                         uint16_t& out_anchor_off,
                         const uint16_t* freq2 = nullptr) noexcept {
    if (!bytes || len < 2u) return false;
    uint16_t best_freq = 0xFFFFu;
    uint16_t best_score = 0xFFFFu;
    size_t best_pos = 0u;
    bool found = false;
    for (size_t i = 0u; i + 1u < len; ++i) {
        if (mask && (mask[i] == 0u || mask[i + 1u] == 0u)) continue;
        const uint16_t sc = X64PairCommonness(bytes[i], bytes[i + 1u]);
        if (freq2) {
            const uint16_t key = static_cast<uint16_t>(
                bytes[i] | (static_cast<uint16_t>(bytes[i + 1u]) << 8));
            const uint16_t fr = freq2[key];
            if (!found || fr < best_freq || (fr == best_freq && sc < best_score)) {
                best_freq = fr;
                best_score = sc;
                best_pos = i;
                found = true;
            }
        } else {
            if (!found || sc < best_score) {
                best_score = sc;
                best_pos = i;
                found = true;
            }
        }
    }
    if (!found || best_pos > 0xFFFFu) return false;
    out_anchor_off = static_cast<uint16_t>(best_pos);
    return true;
}

uint16_t PickRareProbeExcludingPair(const uint8_t* bytes,
                                    const uint8_t* mask,
                                    size_t len,
                                    uint16_t anchor_off) noexcept {
    uint8_t best_sc = 255u;
    size_t best_pos = anchor_off;
    bool found = false;
    for (size_t i = 0u; i < len; ++i) {
        if (i == anchor_off || i == static_cast<size_t>(anchor_off) + 1u) continue;
        if (mask && mask[i] == 0u) continue;
        const uint8_t sc = X64ByteCommonness(bytes[i]);
        if (!found || sc < best_sc) {
            best_sc = sc;
            best_pos = i;
            found = true;
            if (best_sc <= 10u) break;
        }
    }
    return static_cast<uint16_t>(best_pos);
}

inline bool IsReadableProtect(DWORD prot) noexcept {
    if ((prot & (PAGE_NOACCESS | PAGE_GUARD)) != 0u) return false;
    const DWORD base_prot = prot & 0xFFu;
    return base_prot == PAGE_READONLY ||
           base_prot == PAGE_READWRITE ||
           base_prot == PAGE_WRITECOPY ||
           base_prot == PAGE_EXECUTE_READ ||
           base_prot == PAGE_EXECUTE_READWRITE ||
           base_prot == PAGE_EXECUTE_WRITECOPY;
}

struct RvaRange {
    uint32_t beg = 0u;
    uint32_t end = 0u;
};

template <typename T, typename Cmp>
void ParallelSortVector(std::vector<T>& vec, Cmp cmp, bool use_parallel, unsigned max_threads) {
    const size_t n = vec.size();
    if (n <= 1u) return;
    if (!use_parallel || max_threads <= 1u || n < 65536u) {
        std::sort(vec.begin(), vec.end(), cmp);
        return;
    }

    unsigned num_slices = 1u;
    while (num_slices * 2u <= max_threads && num_slices < 8u) {
        num_slices <<= 1u;
    }
    if (num_slices <= 1u) {
        std::sort(vec.begin(), vec.end(), cmp);
        return;
    }

    std::vector<size_t> bounds(static_cast<size_t>(num_slices) + 1u, 0u);
    for (unsigned s = 0u; s <= num_slices; ++s) {
        bounds[s] = (n * static_cast<size_t>(s)) / static_cast<size_t>(num_slices);
    }

    {
        std::vector<std::thread> workers;
        size_t spawned = 0u;
        bool spawn_failed = false;
        try {
            workers.reserve(num_slices - 1u);
            for (unsigned s = 1u; s < num_slices; ++s) {
                workers.emplace_back([&, s]() {
                    std::sort(vec.begin() + static_cast<ptrdiff_t>(bounds[s]),
                              vec.begin() + static_cast<ptrdiff_t>(bounds[s + 1u]), cmp);
                });
                ++spawned;
            }
        } catch (...) {
            spawn_failed = true;
            for (auto& w : workers) {
                if (w.joinable()) w.join();
            }
        }
        std::sort(vec.begin() + static_cast<ptrdiff_t>(bounds[0]),
                  vec.begin() + static_cast<ptrdiff_t>(bounds[1]), cmp);
        if (spawn_failed) {
            for (size_t s = spawned + 1u; s < num_slices; ++s) {
                std::sort(vec.begin() + static_cast<ptrdiff_t>(bounds[s]),
                          vec.begin() + static_cast<ptrdiff_t>(bounds[s + 1u]), cmp);
            }
        } else {
            for (auto& w : workers) {
                if (w.joinable()) w.join();
            }
        }
    }

    std::vector<T> aux(n);
    T* src = vec.data();
    T* dst = aux.data();
    for (unsigned step = 1u; step < num_slices; step <<= 1u) {
        const unsigned pairs = num_slices / (step * 2u);
        if (pairs <= 1u) {
            const size_t lo = bounds[0];
            const size_t mid = bounds[step];
            const size_t hi = bounds[step * 2u];
            std::merge(src + lo, src + mid, src + mid, src + hi, dst + lo, cmp);
        } else {
            std::vector<std::thread> workers;
            size_t spawned = 0u;
            bool spawn_failed = false;
            try {
                workers.reserve(pairs - 1u);
                for (unsigned p = 1u; p < pairs; ++p) {
                    workers.emplace_back([&, p, step]() {
                        const size_t lo = bounds[p * step * 2u];
                        const size_t mid = bounds[p * step * 2u + step];
                        const size_t hi = bounds[(p + 1u) * step * 2u];
                        std::merge(src + lo, src + mid, src + mid, src + hi, dst + lo, cmp);
                    });
                    ++spawned;
                }
            } catch (...) {
                spawn_failed = true;
                for (auto& w : workers) {
                    if (w.joinable()) w.join();
                }
            }
            {
                const size_t lo = bounds[0];
                const size_t mid = bounds[step];
                const size_t hi = bounds[step * 2u];
                std::merge(src + lo, src + mid, src + mid, src + hi, dst + lo, cmp);
            }
            if (spawn_failed) {
                for (size_t p = spawned + 1u; p < pairs; ++p) {
                    const size_t lo = bounds[p * step * 2u];
                    const size_t mid = bounds[p * step * 2u + step];
                    const size_t hi = bounds[(p + 1u) * step * 2u];
                    std::merge(src + lo, src + mid, src + mid, src + hi, dst + lo, cmp);
                }
            } else {
                for (auto& w : workers) {
                    if (w.joinable()) w.join();
                }
            }
        }
        std::swap(src, dst);
    }
    if (src != vec.data()) {
        vec.swap(aux);
    }
}

bool PickRareProbeOffsets(const uint8_t* pat, const uint8_t* msk, size_t len,
                          size_t& out_rare1, size_t& out_rare2) {
    out_rare1 = 0;
    out_rare2 = 0;
    if (!pat || len == 0) return false;
    bool found = false;
    uint8_t best1 = 255, best2 = 255;
    for (size_t i = 0; i < len; ++i) {
        if (msk && !msk[i]) continue;
        const uint8_t sc = X64ByteCommonness(pat[i]);
        if (!found || sc < best1) {
            if (found) {
                best2 = best1;
                out_rare2 = out_rare1;
            }
            best1 = sc;
            out_rare1 = i;
            found = true;
        } else if (sc < best2) {
            best2 = sc;
            out_rare2 = i;
        }
    }
    if (!found) return false;
    if (best2 == 255) out_rare2 = out_rare1;
    return true;
}

template <typename OnHitFn>
void ScanTextLinear(const PeView& pe, const AobPattern& p, OnHitFn&& on_hit) {
    const uint8_t* t_ptr = pe.text.ptr;
    const uint32_t t_va  = pe.text.va;
    const uint32_t t_len = pe.text.SpanSize();
    if (!t_ptr || !p.bytes || p.len == 0 || p.len > t_len) return;

    size_t r1 = 0, r2 = 0;
    if (!PickRareProbeOffsets(p.bytes, p.mask, p.len, r1, r2)) return;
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

inline uint8_t RdataByteCommonness(uint8_t b) noexcept {
    switch (b) {
        case 0x00: return 100;
        case 0xFF: case 0xCC: case 0x20: return 95;
        case '\\': case '/': case '.': case '_': case '@': case '?': case ':': return 90;
        case 'e': case 't': case 'a': case 'i': case 'o': case 'n': case 's': case 'r': return 80;
        case '0': case '1': return 75;
        case 'c': case 'l': case 'p': case 'u': case 'd': case 'm': case 'h': return 70;
        case '-': return 65;
        case 'A': case 'C': case 'E': case 'P': case 'S': case 'T': case 'U': case 'V':
        case 'X': case 'Y': case 'Z': return 60;
        case 'g': case 'b': case 'f': case 'y': case 'w': return 45;
        case 'v': case 'k': case 'x': case 'j': case 'q': case 'z': return 15;
        default:
            if (b >= '2' && b <= '9') return 50;
            if (b >= 'A' && b <= 'Z') return 30;
            if (b >= 0x21 && b <= 0x7E) return 25;
            return 40;
    }
}

inline bool IsAsciiAlpha(uint8_t c) noexcept {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

inline bool IsPathOrIdentStart(uint8_t c) noexcept {
    return IsAsciiAlpha(c) || c == '_' || c == '/' || c == '\\' || c == '.';
}

inline bool IsPathNoiseChar(uint8_t c) noexcept {
    if (IsAsciiAlpha(c) || (c >= '0' && c <= '9')) return false;
    return c != '_' && c != '.' && c != '/' && c != '\\' && c != '-';
}

const uint8_t* RefineSuffixStart(const uint8_t* rdata_ptr,
                                 uint32_t rdata_va,
                                 const uint8_t* str_start,
                                 const uint8_t* hit,
                                 size_t suffix_len,
                                 bool stopped_at_non_nul) noexcept {
    const uint8_t* const full_end = hit + suffix_len;

    if (!stopped_at_non_nul) {
        // Guard against float constants (e.g. 0.5f = 00 00 00 3F) abutting 4B-aligned drive paths.
        const uint32_t start_rva = rdata_va + static_cast<uint32_t>(str_start - rdata_ptr);
        const uint32_t misalign = start_rva & 3u;
        if (misalign != 0u &&
            str_start >= rdata_ptr + 2 &&
            *(str_start - 1) == 0x00u &&
            *(str_start - 2) == 0x00u) {
            const uint8_t* next_a4 = str_start + (4u - misalign);
            if (next_a4 <= hit && next_a4 + 2 < full_end &&
                IsAsciiAlpha(next_a4[0]) && next_a4[1] == ':' &&
                (next_a4[2] == '\\' || next_a4[2] == '/')) {
                bool prefix_looks_like_text = false;
                for (const uint8_t* q = str_start; q < next_a4; ++q) {
                    if (*q == ' ' || *q == '"' || *q == '\'' || *q == '-') {
                        prefix_looks_like_text = true;
                        break;
                    }
                }
                if (!prefix_looks_like_text) return next_a4;
            }
        }
        return str_start;
    }

    for (const uint8_t* p = str_start; p <= hit && p + 2 < full_end; ++p) {
        if (IsAsciiAlpha(p[0]) && p[1] == ':' && (p[2] == '\\' || p[2] == '/')) {
            return p;
        }
    }

    for (const uint8_t* p = str_start; p <= hit && p + 2 < full_end; ++p) {
        if (p[0] == '.' && p[1] == '.' && (p[2] == '\\' || p[2] == '/')) {
            return p;
        }
    }

    const uint8_t* p = str_start;
    const uint32_t start_rva = rdata_va + static_cast<uint32_t>(str_start - rdata_ptr);
    const uint32_t misalign = start_rva & 3u;
    if (misalign != 0u) {
        const uint8_t* next_a4 = str_start + (4u - misalign);
        const uint8_t* scan_hi = (next_a4 < hit) ? next_a4 : hit;
        for (const uint8_t* q = str_start; q < scan_hi; ++q) {
            if (IsPathNoiseChar(*q)) {
                p = q + 1;
            }
        }
        if (p == str_start && misalign == 3u && next_a4 <= hit && IsPathOrIdentStart(*next_a4)) {
            p = next_a4;
        }
    }

    while (p < hit && !IsPathOrIdentStart(*p)) {
        ++p;
    }
    return p;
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
        if (!ins.is_direct_call_rel32 && !ins.is_direct_jmp_rel32 && !ins.is_jcc_rel32) return false;
        if (insn_off + ins.opcode_off != pos) return false;
        const int64_t tgt = static_cast<int64_t>(t_va) + static_cast<int64_t>(insn_off) + ins.len + ins.rel32;
        if (tgt != static_cast<int64_t>(expected_target)) return false;
        out_opcode = t_ptr[insn_off + ins.opcode_off];
        return true;
    }
    if (!ins.has_rip_rel || ins.disp_size != 4) return false;
    if (insn_off + ins.modrm_off != pos) return false;
    const int64_t tgt = static_cast<int64_t>(t_va) + static_cast<int64_t>(insn_off) + ins.len + ins.disp32;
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

    if (in_fn && fn_beg >= t_va && pos_rva >= fn_beg && (pos_rva - fn_beg) <= 131072u) {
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
                    const bool bad_standalone_prefix =
                        (!in_fn && !is_rel32 && op == 0xFFu &&
                         (t_ptr[pos] == 0x25u || t_ptr[pos] == 0x15u) &&
                         cur + 1u < pos &&
                         !(cur + 2u == pos && t_ptr[cur] == 0x48u));
                    if (!bad_standalone_prefix) {
                        out.insn_rva   = t_va + cur;
                        out.fn_begin   = in_fn ? fn_beg : 0u;
                        out.target_rva = expected_target;
                        out.opcode     = op;
                        return true;
                    }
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
        if (pos > win_floor && t_ptr[pos - 1u] == 0x0Fu) {
            const uint32_t cand_off = pos - 1u;
            const sig_x64::InsnInfo ins2 = sig_x64::DecodeInsn(t_ptr + cand_off, limit_end - cand_off);
            if (MatchesCandidateInsn(t_ptr, t_va, cand_off, pos, ins2, true, expected_target, op)) {
                out.insn_rva   = t_va + cand_off;
                out.fn_begin   = in_fn ? fn_beg : 0u;
                out.target_rva = expected_target;
                out.opcode     = op;
                return true;
            }
        }
        return false;
    }

    const uint32_t max_back = ((pos - win_floor) < 10u) ? (pos - win_floor) : 10u;
    if (!in_fn && pos > win_floor && t_ptr[pos - 1u] == 0xFFu &&
        (t_ptr[pos] == 0x25u || t_ptr[pos] == 0x15u)) {
        // Standalone thunk (!in_pdata): allow only FF 25/15 or 48 FF 25/15 without absorbing adjacent thunk tails.
        uint32_t best_off = pos - 1u;
        const sig_x64::InsnInfo ins1 = sig_x64::DecodeInsn(t_ptr + best_off, limit_end - best_off);
        uint8_t op = 0;
        if (MatchesCandidateInsn(t_ptr, t_va, best_off, pos, ins1, false, expected_target, op)) {
            if (pos >= win_floor + 2u && t_ptr[pos - 2u] == 0x48u) {
                const bool prev_is_6b_thunk =
                    (pos >= win_floor + 7u && t_ptr[pos - 7u] == 0xFFu &&
                     (t_ptr[pos - 6u] == 0x25u || t_ptr[pos - 6u] == 0x15u));
                if (!prev_is_6b_thunk) {
                    const uint32_t cand2 = pos - 2u;
                    const sig_x64::InsnInfo ins2 = sig_x64::DecodeInsn(t_ptr + cand2, limit_end - cand2);
                    uint8_t op2 = 0;
                    if (ins2.len == 7u &&
                        MatchesCandidateInsn(t_ptr, t_va, cand2, pos, ins2, false, expected_target, op2)) {
                        best_off = cand2;
                        op = op2;
                    }
                }
            }
            out.insn_rva   = t_va + best_off;
            out.fn_begin   = 0u;
            out.target_rva = expected_target;
            out.opcode     = op;
            return true;
        }
        return false;
    }

    for (uint32_t back = 1u; back <= max_back; ++back) {
        const uint32_t cand_off = pos - back;
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(t_ptr + cand_off, limit_end - cand_off);
        uint8_t op = 0;
        if (MatchesCandidateInsn(t_ptr, t_va, cand_off, pos, ins, false, expected_target, op)) {
            uint32_t best_off = cand_off;
            uint32_t cur_len = ins.len;
            const bool is_ff_thunk = (t_ptr[pos - 1u] == 0xFFu &&
                                      (t_ptr[pos] == 0x25u || t_ptr[pos] == 0x15u));
            auto try_extend = [&](uint32_t cand2) noexcept -> bool {
                const sig_x64::InsnInfo ins2 = sig_x64::DecodeInsn(t_ptr + cand2, limit_end - cand2);
                uint8_t op2 = 0;
                if (ins2.len == cur_len + (best_off - cand2) &&
                    MatchesCandidateInsn(t_ptr, t_va, cand2, pos, ins2, false, expected_target, op2)) {
                    best_off = cand2;
                    cur_len = ins2.len;
                    op = op2;
                    return true;
                }
                return false;
            };
            while (best_off > win_floor && cur_len < 15u) {
                if (best_off < pos - 1u) {
                    const uint8_t cur_head = t_ptr[best_off];
                    if (cur_head == 0x62u || cur_head == 0xC4u || cur_head == 0xC5u) break;
                } else if (!is_ff_thunk) {
                    if (best_off >= win_floor + 4u && t_ptr[best_off - 4u] == 0x62u &&
                        try_extend(best_off - 4u)) {
                        break;
                    }
                    if (best_off >= win_floor + 3u && t_ptr[best_off - 3u] == 0xC4u &&
                        try_extend(best_off - 3u)) {
                        break;
                    }
                    if (best_off >= win_floor + 2u && t_ptr[best_off - 2u] == 0xC5u &&
                        try_extend(best_off - 2u)) {
                        break;
                    }
                    if (best_off >= win_floor + 2u && t_ptr[best_off - 2u] == 0x0Fu &&
                        (t_ptr[best_off - 1u] == 0x38u || t_ptr[best_off - 1u] == 0x3Au) &&
                        try_extend(best_off - 2u)) {
                        continue;
                    }
                    if (t_ptr[best_off - 1u] == 0x0Fu && try_extend(best_off - 1u)) {
                        continue;
                    }
                }
                const uint8_t b1 = t_ptr[best_off - 1u];
                if (is_ff_thunk) {
                    if (best_off == pos - 1u && b1 == 0x48u) {
                        try_extend(best_off - 1u);
                    }
                    break;
                }
                const bool is_rex = ((b1 & 0xF0u) == 0x40u);
                const bool is_leg = (b1 == 0x66u || b1 == 0x67u || b1 == 0xF0u || b1 == 0xF2u ||
                                     b1 == 0xF3u || b1 == 0x26u || b1 == 0x2Eu || b1 == 0x36u ||
                                     b1 == 0x3Eu || b1 == 0x64u || b1 == 0x65u);
                if ((is_rex || is_leg) && try_extend(best_off - 1u)) {
                    continue;
                }
                break;
            }
            out.insn_rva   = t_va + best_off;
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
    if (len == 0) {
        out_off = 0u;
        out_len = 0u;
        return;
    }
    if (!mask) {
        out_off = 0u;
        out_len = static_cast<uint8_t>(len > 255u ? 255u : len);
        return;
    }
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

void ResolveUniqueBodies(const PeView& pe, const UnwindBodyKey* keys,
                         uint32_t* rvas, size_t count) noexcept {
    if (!rvas || !count) return;
    std::fill_n(rvas, count, 0u);
    if (!pe.valid || !keys) return;
    for (const auto& fn : pe.pdata_fns) {
        if (!fn.begin_rva || fn.end_rva <= fn.begin_rva) continue;
        const uint32_t size = fn.end_rva - fn.begin_rva;
        if (!pe.IsTextRva(fn.begin_rva, size)) continue;
        uint64_t hash = 0;
        bool hashed = false;
        for (size_t i = 0; i < count; ++i) {
            if (keys[i].bytes != size) continue;
            if (!hashed) {
                const auto* code = pe.RvaToPtr(fn.begin_rva, size);
                if (!code) break;
                hash = Fnv1a64(code, size);
                hashed = true;
            }
            if (keys[i].fnv == hash)
                rvas[i] = rvas[i] ? UINT32_MAX : fn.begin_rva;
        }
    }
    for (size_t i = 0; i < count; ++i)
        if (rvas[i] == UINT32_MAX) rvas[i] = 0;
}

uint64_t Fnv1a64(const void* data, size_t len, uint64_t seed) {
    if (!data || len == 0) return seed;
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
                          import_dir_rva, import_dir_sz,
                          delay_import_dir_rva, delay_import_dir_sz,
                          exc_dir_rva, exc_dir_sz,
                          sec_offset, num_secs)) {
        return false;
    }

    base = module_base;
    ptr_base = is_live_relocated ? static_cast<uint64_t>(module_base) : image_base;
    allow_parallel = !is_live_relocated;

    std::vector<IMAGE_SECTION_HEADER> secs(num_secs);
    if (!detail::SafeCopyBytesPod(module_base + sec_offset, secs.data(), num_secs * sizeof(IMAGE_SECTION_HEADER))) {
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
        ps.is_mapped = true;
        if (ps.va == 0 || ps.va >= size_of_image) continue;
        const uint32_t max_span = size_of_image - ps.va;
        if (ps.vsize > max_span) ps.vsize = max_span;
        if (ps.raw_size > max_span) ps.raw_size = max_span;
        if (ps.SpanSize() == 0u) continue;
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
        pdata.is_mapped = true;
        std::memcpy(pdata.name, ".pdata", 7);
    }

    if (!text.ptr || !rdata.ptr || !data.ptr || !pdata.ptr) return false;

    auto rva_in_any_section = [&](uint32_t rva, size_t len) noexcept -> bool {
        if (rdata.ContainsRva(rva, len)) return true;
        if (pdata.ContainsRva(rva, len)) return true;
        for (const auto& sec : all_sections) {
            if (sec.ContainsRva(rva, len)) return true;
        }
        return false;
    };

    std::vector<RvaRange> readable_ranges;
    if (is_live_relocated) {
        readable_ranges.reserve(16u);
        uint32_t cur_rva = 0u;
        while (cur_rva < size_of_image) {
            MEMORY_BASIC_INFORMATION mbi{};
            if (VirtualQuery(reinterpret_cast<LPCVOID>(base + cur_rva), &mbi, sizeof(mbi)) == 0u ||
                mbi.RegionSize == 0u) {
                break;
            }
            const uintptr_t reg_end_addr = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
            const uintptr_t img_end_addr = base + static_cast<uintptr_t>(size_of_image);
            const uintptr_t clamped_end = (reg_end_addr < img_end_addr) ? reg_end_addr : img_end_addr;
            if (clamped_end <= base + cur_rva) break;
            const uint32_t next_rva = static_cast<uint32_t>(clamped_end - base);
            if (mbi.State == MEM_COMMIT && IsReadableProtect(mbi.Protect)) {
                if (!readable_ranges.empty() && readable_ranges.back().end == cur_rva) {
                    readable_ranges.back().end = next_rva;
                } else {
                    readable_ranges.push_back(RvaRange{cur_rva, next_rva});
                }
            }
            cur_rva = next_rva;
        }
    }

    auto fast_read_rva = [&](uint32_t rva, void* dst, size_t len) noexcept -> bool {
        if (len == 0u || rva > size_of_image || len > static_cast<size_t>(size_of_image - rva)) {
            return false;
        }
        if (!is_live_relocated) {
            std::memcpy(dst, reinterpret_cast<const void*>(base + rva), len);
            return true;
        }
        const uint32_t end_rva = rva + static_cast<uint32_t>(len);
        for (const auto& rg : readable_ranges) {
            if (rva >= rg.beg && end_rva <= rg.end) {
                std::memcpy(dst, reinterpret_cast<const void*>(base + rva), len);
                return true;
            }
            if (rg.beg > rva) break;
        }
        return false;
    };

    auto resolve_primary_begin = [&](uint32_t begin_rva, uint32_t unwind_rva) noexcept -> uint32_t {
        uint32_t cur_begin = begin_rva;
        uint32_t cur_unwind = unwind_rva;
        for (uint32_t depth = 0u; depth < 16u; ++depth) {
            if (cur_unwind == 0u) break;
            if ((cur_unwind & 1u) != 0u) {
                const uint32_t rf_rva = cur_unwind & ~1u;
                if (!rva_in_any_section(rf_rva, 12u)) break;
                uint32_t rf[3]{};
                if (!fast_read_rva(rf_rva, rf, sizeof(rf))) break;
                const uint32_t cb = rf[0];
                const uint32_t ce = rf[1];
                const uint32_t cu = rf[2];
                if (ce <= cb || !IsExecRva(cb, 1u) || (cb == cur_begin && cu == cur_unwind)) break;
                cur_begin = cb;
                cur_unwind = cu;
                continue;
            }
            if (!rva_in_any_section(cur_unwind, 4u)) break;
            uint8_t ui[4]{};
            if (!fast_read_rva(cur_unwind, ui, sizeof(ui))) break;
            const uint8_t ver_flags = ui[0];
            const uint8_t version = static_cast<uint8_t>(ver_flags & 0x07u);
            const uint8_t flags = static_cast<uint8_t>((ver_flags >> 3) & 0x1Fu);
            if (version != 1u && version != 2u) break;
            if ((flags & 0x04u) == 0u) break;

            const uint32_t code_count = ui[2];
            const uint32_t chain_off = 4u + (((code_count + 1u) & ~1u) * 2u);
            if (cur_unwind > 0xFFFFFFFFu - chain_off) break;
            const uint32_t rf_rva = cur_unwind + chain_off;
            if (!rva_in_any_section(rf_rva, 12u)) break;

            uint32_t rf[3]{};
            if (!fast_read_rva(rf_rva, rf, sizeof(rf))) break;
            const uint32_t cb = rf[0];
            const uint32_t ce = rf[1];
            const uint32_t cu = rf[2];
            if (ce <= cb || !IsExecRva(cb, 1u)) break;
            if (cb == cur_begin && cu == cur_unwind) break;
            cur_begin = cb;
            cur_unwind = cu;
        }
        return cur_begin;
    };

    const uint32_t pspan = pdata.SpanSize();
    const size_t max_entries = pspan / 12u;
    pdata_fns.reserve(max_entries);

    bool pdata_fully_readable = !is_live_relocated;
    if (is_live_relocated && pspan > 0u) {
        const uint32_t p_end = pdata.va + pspan;
        for (const auto& rg : readable_ranges) {
            if (pdata.va >= rg.beg && p_end <= rg.end) {
                pdata_fully_readable = true;
                break;
            }
        }
    }

    if (pdata_fully_readable) {
        for (size_t i = 0u; i < max_entries; ++i) {
            uint32_t entry[3]{};
            std::memcpy(entry, pdata.ptr + i * 12u, sizeof(entry));
            const uint32_t b = entry[0], e = entry[1], u = entry[2];
            if (b == 0u && e == 0u) break;
            if (e > b && e <= size_of_image && IsExecRva(b, e - b)) {
                const uint32_t primary_b = resolve_primary_begin(b, u);
                pdata_fns.push_back(RuntimeFn{b, e, primary_b});
            }
        }
    } else {
        static constexpr size_t kPdataBatchEntries = 1024u;
        std::array<uint32_t, kPdataBatchEntries * 3u> pdata_batch{};
        bool pdata_done = false;
        for (size_t base_i = 0; base_i < max_entries && !pdata_done; base_i += kPdataBatchEntries) {
            const size_t rem = max_entries - base_i;
            const size_t batch_n = (rem < kPdataBatchEntries) ? rem : kPdataBatchEntries;
            const uintptr_t batch_src = reinterpret_cast<uintptr_t>(pdata.ptr + base_i * 12u);
            if (!detail::SafeCopyBytesPod(batch_src, pdata_batch.data(), batch_n * 12u)) {
                for (size_t j = 0; j < batch_n; ++j) {
                    uint32_t entry[3]{};
                    if (!detail::SafeCopyBytesPod(batch_src + j * 12u, entry, sizeof(entry))) {
                        pdata_done = true;
                        break;
                    }
                    const uint32_t b = entry[0], e = entry[1], u = entry[2];
                    if (b == 0u && e == 0u) {
                        pdata_done = true;
                        break;
                    }
                    if (e > b && e <= size_of_image && IsExecRva(b, e - b)) {
                        const uint32_t primary_b = resolve_primary_begin(b, u);
                        pdata_fns.push_back(RuntimeFn{b, e, primary_b});
                    }
                }
                break;
            }
            for (size_t j = 0; j < batch_n; ++j) {
                const uint32_t b = pdata_batch[j * 3u + 0u];
                const uint32_t e = pdata_batch[j * 3u + 1u];
                const uint32_t u = pdata_batch[j * 3u + 2u];
                if (b == 0u && e == 0u) {
                    pdata_done = true;
                    break;
                }
                if (e > b && e <= size_of_image && IsExecRva(b, e - b)) {
                    const uint32_t primary_b = resolve_primary_begin(b, u);
                    pdata_fns.push_back(RuntimeFn{b, e, primary_b});
                }
            }
        }
    }
    if (pdata_fns.empty()) return false;

    bool sorted = true;
    for (size_t i = 1; i < pdata_fns.size(); ++i) {
        if (pdata_fns[i].begin_rva < pdata_fns[i - 1].begin_rva ||
            (pdata_fns[i].begin_rva == pdata_fns[i - 1].begin_rva &&
             pdata_fns[i].end_rva < pdata_fns[i - 1].end_rva)) {
            sorted = false;
            break;
        }
    }
    if (!sorted) {
        std::sort(pdata_fns.begin(), pdata_fns.end(), [](const RuntimeFn& a, const RuntimeFn& b) {
            if (a.begin_rva != b.begin_rva) return a.begin_rva < b.begin_rva;
            return a.end_rva < b.end_rva;
        });
    }

    pdata_chain_index.clear();
    for (size_t i = 0; i < pdata_fns.size(); ++i) {
        const auto& fn = pdata_fns[i];
        if (fn.primary_begin_rva != 0u && fn.primary_begin_rva != fn.begin_rva) {
            pdata_chain_index.emplace_back(fn.primary_begin_rva, static_cast<uint32_t>(i));
        }
    }
    if (pdata_chain_index.size() > 1u) {
        std::sort(pdata_chain_index.begin(), pdata_chain_index.end(),
                  [](const std::pair<uint32_t, uint32_t>& a,
                     const std::pair<uint32_t, uint32_t>& b) {
                      if (a.first != b.first) return a.first < b.first;
                      return a.second < b.second;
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

bool PeView::LookupPrimaryFunction(uint32_t rva,
                                   uint32_t& out_primary_begin,
                                   uint32_t& out_chunk_begin,
                                   uint32_t& out_chunk_end) const {
    if (pdata_fns.empty()) return false;
    auto it = std::upper_bound(
        pdata_fns.begin(), pdata_fns.end(), rva,
        [](uint32_t val, const RuntimeFn& fn) { return val < fn.begin_rva; });
    if (it == pdata_fns.begin()) return false;
    --it;
    if (rva >= it->begin_rva && rva < it->end_rva) {
        out_chunk_begin = it->begin_rva;
        out_chunk_end = it->end_rva;
        out_primary_begin = (it->primary_begin_rva != 0u) ? it->primary_begin_rva : it->begin_rva;
        return true;
    }
    return false;
}

bool PeView::IsExecRva(uint32_t rva, uint32_t len) const {
    if (text.ContainsRva(rva, len)) return true;
    for (const auto& sec : all_sections) {
        if ((sec.characteristics & IMAGE_SCN_MEM_EXECUTE) != 0u &&
            sec.ContainsRva(rva, len)) {
            return true;
        }
    }
    return false;
}

const uint8_t* PeView::RvaToPtr(uint32_t rva, size_t min_bytes) const {
    if (!valid || min_bytes == 0u) return nullptr;
    if (rva > size_of_image || min_bytes > static_cast<size_t>(size_of_image - rva)) return nullptr;
    return reinterpret_cast<const uint8_t*>(base + rva);
}

bool PeView::ReadU32(uint32_t rva, uint32_t& out) const {
    const uint8_t* p = RvaToPtr(rva, 4);
    if (!p) return false;
    return detail::SafeCopyBytesPod(reinterpret_cast<uintptr_t>(p), &out, sizeof(out));
}

bool PeView::ReadU64(uint32_t rva, uint64_t& out) const {
    const uint8_t* p = RvaToPtr(rva, 8);
    if (!p) return false;
    return detail::SafeCopyBytesPod(reinterpret_cast<uintptr_t>(p), &out, sizeof(out));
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
    if (!valid || !dll_name_ci || !dll_name_ci[0] || !func_name || !func_name[0]) return 0u;

    auto safe_read_u64 = [this](uint64_t rva64, uint64_t& out_val) noexcept -> bool {
        if (rva64 + 8ULL > static_cast<uint64_t>(size_of_image)) return false;
        const uint8_t* p = RvaToPtr(static_cast<uint32_t>(rva64), 8u);
        if (!p) return false;
        return detail::SafeCopyBytesPod(reinterpret_cast<uintptr_t>(p), &out_val, sizeof(out_val));
    };

    if (import_dir_rva != 0u && import_dir_rva < size_of_image) {
        for (size_t guard = 0; guard < 1024u; ++guard) {
            const uint64_t desc_off = static_cast<uint64_t>(guard) * sizeof(IMAGE_IMPORT_DESCRIPTOR);
            const uint64_t desc_rva64 = static_cast<uint64_t>(import_dir_rva) + desc_off;
            if (desc_rva64 + sizeof(IMAGE_IMPORT_DESCRIPTOR) > static_cast<uint64_t>(size_of_image)) break;
            const uint8_t* desc_ptr = RvaToPtr(static_cast<uint32_t>(desc_rva64), sizeof(IMAGE_IMPORT_DESCRIPTOR));
            if (!desc_ptr) break;

            IMAGE_IMPORT_DESCRIPTOR desc{};
            if (!detail::SafeCopyBytesPod(reinterpret_cast<uintptr_t>(desc_ptr), &desc, sizeof(desc))) break;
            if (desc.Name == 0u && desc.FirstThunk == 0u) break;
            if (desc.Name == 0u || !SafeReadBoundedStrEq(*this, desc.Name, dll_name_ci, true)) continue;

            const uint32_t ilt_rva = (desc.OriginalFirstThunk != 0u) ? desc.OriginalFirstThunk : desc.FirstThunk;
            const uint32_t iat_rva = desc.FirstThunk;
            if (ilt_rva == 0u || iat_rva == 0u) continue;

            for (uint32_t idx = 0u; idx < 16384u; ++idx) {
                const uint64_t ilt_entry = static_cast<uint64_t>(ilt_rva) + static_cast<uint64_t>(idx) * 8ULL;
                const uint64_t iat_entry = static_cast<uint64_t>(iat_rva) + static_cast<uint64_t>(idx) * 8ULL;
                if (iat_entry + 8ULL > static_cast<uint64_t>(size_of_image)) break;

                uint64_t thunk = 0u;
                if (!safe_read_u64(ilt_entry, thunk) || thunk == 0u) break;
                if ((thunk & IMAGE_ORDINAL_FLAG64) != 0u) continue;
                if (thunk >= static_cast<uint64_t>(size_of_image) || thunk + 2ULL >= static_cast<uint64_t>(size_of_image)) {
                    continue;
                }
                const uint32_t name_rva = static_cast<uint32_t>(thunk + 2ULL);
                if (SafeReadBoundedStrEq(*this, name_rva, func_name, false)) {
                    return static_cast<uint32_t>(iat_entry);
                }
            }
        }
    }

    // Delay-Import Directory (.didat) supports both RVA (grAttrs & 1) and legacy VA forms.
    if (delay_import_dir_rva != 0u && delay_import_dir_rva < size_of_image) {
        auto va_to_rva = [this](uint64_t val, uint32_t& out_rva) noexcept -> bool {
            if (val >= ptr_base && (val - ptr_base) < static_cast<uint64_t>(size_of_image)) {
                out_rva = static_cast<uint32_t>(val - ptr_base);
                return true;
            }
            if (val >= image_base && (val - image_base) < static_cast<uint64_t>(size_of_image)) {
                out_rva = static_cast<uint32_t>(val - image_base);
                return true;
            }
            return false;
        };

        struct DelayImportDescRaw {
            uint32_t grAttrs;
            uint32_t dll_name;
            uint32_t hmod;
            uint32_t iat;
            uint32_t int_tbl;
            uint32_t bound_iat;
            uint32_t unload_iat;
            uint32_t timestamp;
        };

        for (size_t guard = 0; guard < 1024u; ++guard) {
            const uint64_t desc_off = static_cast<uint64_t>(guard) * sizeof(DelayImportDescRaw);
            if (delay_import_dir_sz >= sizeof(DelayImportDescRaw) &&
                desc_off + sizeof(DelayImportDescRaw) > static_cast<uint64_t>(delay_import_dir_sz)) {
                break;
            }
            const uint64_t desc_rva64 = static_cast<uint64_t>(delay_import_dir_rva) + desc_off;
            if (desc_rva64 + sizeof(DelayImportDescRaw) > static_cast<uint64_t>(size_of_image)) break;
            const uint8_t* desc_ptr = RvaToPtr(static_cast<uint32_t>(desc_rva64), sizeof(DelayImportDescRaw));
            if (!desc_ptr) break;

            DelayImportDescRaw desc{};
            if (!detail::SafeCopyBytesPod(reinterpret_cast<uintptr_t>(desc_ptr), &desc, sizeof(desc))) break;
            if (desc.dll_name == 0u && desc.iat == 0u) break;

            const bool rva_based = (desc.grAttrs & 1u) != 0u;
            uint32_t dll_rva = 0u;
            uint32_t iat_rva = 0u;
            uint32_t int_rva = 0u;
            if (rva_based) {
                dll_rva = desc.dll_name;
                iat_rva = desc.iat;
                int_rva = desc.int_tbl;
            } else {
                if (!va_to_rva(desc.dll_name, dll_rva)) continue;
                if (!va_to_rva(desc.iat, iat_rva)) continue;
                if (!va_to_rva(desc.int_tbl, int_rva)) continue;
            }
            if (dll_rva == 0u || iat_rva == 0u || int_rva == 0u) continue;
            if (!SafeReadBoundedStrEq(*this, dll_rva, dll_name_ci, true)) continue;

            for (uint32_t idx = 0u; idx < 16384u; ++idx) {
                const uint64_t int_entry = static_cast<uint64_t>(int_rva) + static_cast<uint64_t>(idx) * 8ULL;
                const uint64_t iat_entry = static_cast<uint64_t>(iat_rva) + static_cast<uint64_t>(idx) * 8ULL;
                if (iat_entry + 8ULL > static_cast<uint64_t>(size_of_image)) break;

                uint64_t thunk = 0u;
                if (!safe_read_u64(int_entry, thunk) || thunk == 0u) break;
                if ((thunk & IMAGE_ORDINAL_FLAG64) != 0u) continue;

                uint32_t ibn_rva = 0u;
                if (rva_based) {
                    if (thunk >= static_cast<uint64_t>(size_of_image)) continue;
                    ibn_rva = static_cast<uint32_t>(thunk);
                } else {
                    if (!va_to_rva(thunk, ibn_rva)) continue;
                }
                if (static_cast<uint64_t>(ibn_rva) + 2ULL >= static_cast<uint64_t>(size_of_image)) continue;
                if (SafeReadBoundedStrEq(*this, ibn_rva + 2u, func_name, false)) {
                    return static_cast<uint32_t>(iat_entry);
                }
            }
        }
    }

    return 0u;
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

std::vector<uint32_t> PeView::FindAllStringsRdata(const char* str,
                                                  size_t len,
                                                  bool require_nul_term,
                                                  bool suffix_match,
                                                  size_t max_hits) const {
    std::vector<uint32_t> out;
    if (!valid || !rdata.ptr || !str || len == 0u || max_hits == 0u) return out;
    const size_t span = rdata.SpanSize();
    const size_t match_len = require_nul_term ? (len + 1u) : len;
    if (match_len > span) return out;

    size_t probe_off = 0u;
    uint8_t best_score = 255u;
    for (size_t i = 0u; i < len; ++i) {
        const uint8_t sc = RdataByteCommonness(static_cast<uint8_t>(str[i]));
        if (sc < best_score) {
            best_score = sc;
            probe_off = i;
        }
    }
    const uint8_t probe_byte = static_cast<uint8_t>(str[probe_off]);
    const uint8_t* p = rdata.ptr + probe_off;
    const uint8_t* end = rdata.ptr + (span - match_len + probe_off + 1u);

    while (p < end && out.size() < max_hits) {
        const auto* probe_hit = static_cast<const uint8_t*>(
            std::memchr(p, probe_byte, static_cast<size_t>(end - p)));
        if (!probe_hit) break;
        const uint8_t* hit = probe_hit - probe_off;
        if (std::memcmp(hit, str, len) == 0 &&
            (!require_nul_term || hit[len] == 0u)) {
            const uint8_t* str_start = hit;
            if (suffix_match) {
                bool stopped_at_non_nul = false;
                size_t back = 0u;
                while (str_start > rdata.ptr && back < 512u) {
                    const uint8_t prev = *(str_start - 1);
                    if (prev < 0x20u || prev > 0x7Eu) {
                        if (prev != 0x00u) stopped_at_non_nul = true;
                        break;
                    }
                    --str_start;
                    ++back;
                }
                if (back == 512u && str_start > rdata.ptr && *(str_start - 1) != 0x00u) {
                    stopped_at_non_nul = true;
                }
                if (str_start < hit) {
                    str_start = RefineSuffixStart(rdata.ptr, rdata.va, str_start, hit, len, stopped_at_non_nul);
                }
            }
            const uint32_t rva = rdata.va + static_cast<uint32_t>(str_start - rdata.ptr);
            if (std::find(out.begin(), out.end(), rva) == out.end()) {
                out.push_back(rva);
            }
        }
        p = probe_hit + 1;
    }
    return out;
}

uint32_t PeView::FindUniqueStringSuffixRdata(const char* suffix, size_t suffix_len) const {
    const auto hits = FindAllStringsRdata(suffix, suffix_len, true, true, 2u);
    return (hits.size() == 1u) ? hits[0] : 0u;
}

void MultiAobScanner::Clear() { patterns_.clear(); }
void MultiAobScanner::Reserve(size_t n) { patterns_.reserve(n); }

void MultiAobScanner::AddPattern(uint32_t id, const uint8_t* bytes, const uint8_t* mask, uint16_t len) {
    if (!bytes || len == 0u) return;
    AobPattern p{};
    p.id = id;
    p.bytes = bytes;
    p.mask = mask;
    p.len = len;
    ComputeBestAnchor(mask, len, p.anchor_off, p.anchor_len);
    patterns_.push_back(p);
}

namespace {

void ScanPatternsTextImpl(const PeView& pe,
                          const std::vector<AobPattern>& pats,
                          bool map_to_primary_fn,
                          std::vector<AobHitList>& out_hits) {
    out_hits.clear();
    const size_t pat_count = pats.size();
    out_hits.resize(pat_count);
    for (size_t i = 0; i < pat_count; ++i) {
        out_hits[i].id = pats[i].id;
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

    std::vector<uint16_t> freq;
    const uint16_t* freq_ptr = SampleTextBigramFreq(t_ptr, t_len, pat_count, freq);

    uint32_t max_pat_len = 0;
    size_t bucketed_count = 0;
    for (uint32_t i = 0; i < static_cast<uint32_t>(pat_count); ++i) {
        const auto& p = pats[i];
        if (!p.bytes || p.len == 0 || p.len > t_len) continue;
        uint16_t aoff = 0u;
        if (!PickBest2ByteAnchor(p.bytes, p.mask, p.len, aoff, freq_ptr)) {
            fallback_idx.push_back(i);
            continue;
        }
        anchor_pos[i] = aoff;

        const uint16_t key = static_cast<uint16_t>(
            p.bytes[aoff] | (static_cast<uint16_t>(p.bytes[aoff + 1u]) << 8));
        next[i] = head[key];
        head[key] = i;
        occ[key >> 6] |= (1ULL << (key & 63u));

        const uint16_t r_pos = PickRareProbeExcludingPair(p.bytes, p.mask, p.len, aoff);
        rare_off[i]  = r_pos;
        rare_byte[i] = p.bytes[r_pos];

        if (p.len > max_pat_len) max_pat_len = p.len;
        ++bucketed_count;
    }

    if (bucketed_count > 0 && t_len >= 2u) {
        static constexpr uint32_t kChunkSize = 4u * 1024u * 1024u;
        const size_t num_chunks = (static_cast<size_t>(t_len) + kChunkSize - 1u) / kChunkSize;
        const unsigned num_threads = (num_chunks > 1u) ? detail::CalcWorkerCount(pe, num_chunks) : 1u;

        std::vector<std::vector<std::pair<uint32_t, uint32_t>>> chunk_hits(num_chunks);
        std::atomic<size_t> next_chunk{0};

        const uint64_t* const occ_ptr = occ.data();
        const uint32_t* const head_ptr = head.data();
        const uint32_t* const next_ptr = next.data();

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
                const uint32_t scan_end = (static_cast<uint64_t>(chunk_end) + max_pat_len < t_len)
                                              ? (chunk_end + max_pat_len)
                                              : t_len;

                auto& local_out = chunk_hits[c];
                auto check_bucket = [&](uint32_t hit_pos, uint16_t key) {
                    for (uint32_t idx = head_ptr[key]; idx != kNil; idx = next_ptr[idx]) {
                        if (chunk_sat[idx]) continue;
                        const uint32_t aoff = anchor_pos[idx];
                        if (hit_pos < aoff) continue;
                        const uint32_t cand_off = hit_pos - aoff;
                        if (cand_off < chunk_beg || cand_off >= chunk_end) continue;
                        const auto& p = pats[idx];
                        if (cand_off + p.len > t_len) continue;
                        if (t_ptr[cand_off + rare_off[idx]] != rare_byte[idx]) continue;
                        if (!MatchAobAt(t_ptr + cand_off, p.bytes, p.mask, p.len)) continue;

                        const uint32_t hit_rva = t_va + cand_off;
                        local_out.emplace_back(idx, hit_rva);
                        if (chunk_cnt[idx] < 65535u) ++chunk_cnt[idx];
                        if (!map_to_primary_fn) {
                            if (chunk_cnt[idx] >= 2u) {
                                chunk_sat[idx] = 1u;
                            }
                        } else if (chunk_cnt[idx] >= 4u) {
                            uint32_t prim = 0, cb = 0, ce = 0;
                            if (pe.LookupPrimaryFunction(hit_rva, prim, cb, ce)) {
                                if (chunk_fn0[idx] == 0u) {
                                    chunk_fn0[idx] = prim;
                                } else if (chunk_fn0[idx] != prim) {
                                    chunk_sat[idx] = 1u;
                                }
                            }
                        }
                    }
                };

                uint32_t pos = chunk_beg;
                const uint32_t unroll_limit = (scan_end >= 8u) ? (scan_end - 7u) : chunk_beg;
                for (; pos < unroll_limit; pos += 7u) {
                    uint64_t w = 0ULL;
                    std::memcpy(&w, t_ptr + pos, 8u);
                    const uint16_t k0 = static_cast<uint16_t>(w);
                    const uint16_t k1 = static_cast<uint16_t>(w >> 8);
                    const uint16_t k2 = static_cast<uint16_t>(w >> 16);
                    const uint16_t k3 = static_cast<uint16_t>(w >> 24);
                    const uint16_t k4 = static_cast<uint16_t>(w >> 32);
                    const uint16_t k5 = static_cast<uint16_t>(w >> 40);
                    const uint16_t k6 = static_cast<uint16_t>(w >> 48);
                    const uint64_t m0 = (occ_ptr[k0 >> 6] >> (k0 & 63u)) & 1ULL;
                    const uint64_t m1 = (occ_ptr[k1 >> 6] >> (k1 & 63u)) & 1ULL;
                    const uint64_t m2 = (occ_ptr[k2 >> 6] >> (k2 & 63u)) & 1ULL;
                    const uint64_t m3 = (occ_ptr[k3 >> 6] >> (k3 & 63u)) & 1ULL;
                    const uint64_t m4 = (occ_ptr[k4 >> 6] >> (k4 & 63u)) & 1ULL;
                    const uint64_t m5 = (occ_ptr[k5 >> 6] >> (k5 & 63u)) & 1ULL;
                    const uint64_t m6 = (occ_ptr[k6 >> 6] >> (k6 & 63u)) & 1ULL;
                    if ((m0 | m1 | m2 | m3 | m4 | m5 | m6) == 0ULL) continue;
                    if (m0) check_bucket(pos, k0);
                    if (m1) check_bucket(pos + 1u, k1);
                    if (m2) check_bucket(pos + 2u, k2);
                    if (m3) check_bucket(pos + 3u, k3);
                    if (m4) check_bucket(pos + 4u, k4);
                    if (m5) check_bucket(pos + 5u, k5);
                    if (m6) check_bucket(pos + 6u, k6);
                }
                for (; pos + 1u < scan_end; ++pos) {
                    const uint16_t key = static_cast<uint16_t>(
                        t_ptr[pos] | (static_cast<uint16_t>(t_ptr[pos + 1u]) << 8));
                    if ((occ_ptr[key >> 6] & (1ULL << (key & 63u))) == 0ULL) continue;
                    check_bucket(pos, key);
                }
            }
        };

        if (num_threads <= 1u) {
            worker_fn();
        } else {
            std::vector<std::thread> workers;
            try {
                workers.reserve(num_threads - 1u);
                for (unsigned t = 1u; t < num_threads; ++t) {
                    workers.emplace_back(worker_fn);
                }
            } catch (...) {
            }
            worker_fn();
            for (auto& w : workers) {
                if (w.joinable()) w.join();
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
            if (!map_to_primary_fn) {
                for (uint32_t hit_rva : rvas) {
                    RecordHit(out_hits[i], hit_rva);
                    if (out_hits[i].hit_count >= 2u) break;
                }
            } else {
                for (uint32_t hit_rva : rvas) {
                    uint32_t prim = 0, cb = 0, ce = 0;
                    if (pe.LookupPrimaryFunction(hit_rva, prim, cb, ce)) {
                        RecordHit(out_hits[i], prim);
                        if (out_hits[i].hit_count >= 2u) break;
                    }
                }
            }
        }
    }

    for (uint32_t idx : fallback_idx) {
        if (!map_to_primary_fn) {
            ScanTextLinear(pe, pats[idx], [&](uint32_t hit_rva) {
                RecordHit(out_hits[idx], hit_rva);
                return out_hits[idx].hit_count <= 1u;
            });
        } else {
            ScanTextLinear(pe, pats[idx], [&](uint32_t hit_rva) {
                uint32_t prim = 0, cb = 0, ce = 0;
                if (pe.LookupPrimaryFunction(hit_rva, prim, cb, ce)) {
                    RecordHit(out_hits[idx], prim);
                    return out_hits[idx].hit_count <= 1u;
                }
                return true;
            });
        }
    }
}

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
        if (!p.bytes || p.len == 0u) continue;
        if (p.len >= 2 && (!p.mask || (p.mask[0] != 0 && p.mask[1] != 0))) {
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
        num_threads = detail::CalcWorkerCount(pe, 8u);
    }

    if (num_threads <= 1u) {
        scan_range(0, fn_count, out_hits);
    } else {
        std::vector<std::vector<AobHitList>> local_hits(num_threads - 1u);
        for (auto& lh : local_hits) {
            lh.resize(pat_count);
        }
        std::vector<std::thread> workers;
        size_t spawned = 0u;
        bool spawn_failed = false;
        try {
            workers.reserve(num_threads - 1u);
            for (unsigned t = 1u; t < num_threads; ++t) {
                const size_t beg = (fn_count * static_cast<size_t>(t)) / static_cast<size_t>(num_threads);
                const size_t end = (fn_count * static_cast<size_t>(t + 1u)) / static_cast<size_t>(num_threads);
                workers.emplace_back([&, beg, end, slot = t - 1u]() {
                    scan_range(beg, end, local_hits[slot]);
                });
                ++spawned;
            }
        } catch (...) {
            spawn_failed = true;
            for (auto& w : workers) {
                if (w.joinable()) w.join();
            }
        }
        const size_t main_end = fn_count / static_cast<size_t>(num_threads);
        scan_range(0, main_end, out_hits);

        if (spawn_failed) {
            if (spawned + 1u < num_threads) {
                const size_t rem_beg = (fn_count * (spawned + 1u)) / static_cast<size_t>(num_threads);
                scan_range(rem_beg, fn_count, out_hits);
            }
        } else {
            for (auto& w : workers) {
                if (w.joinable()) w.join();
            }
        }
        for (size_t s = 0u; s < spawned; ++s) {
            const auto& lh = local_hits[s];
            for (size_t i = 0; i < pat_count; ++i) {
                MergeHitList(out_hits[i], lh[i]);
            }
        }
    }

    std::vector<uint32_t> miss_idx;
    for (uint32_t i = 0u; i < static_cast<uint32_t>(pat_count); ++i) {
        if (out_hits[i].hit_count == 0u) {
            miss_idx.push_back(i);
        }
    }
    const size_t leaf_count = miss_idx.size();
    if (leaf_count == 1u) {
        const uint32_t i = miss_idx[0];
        ScanTextLinear(pe, patterns_[i], [&](uint32_t rva) {
            RecordHit(out_hits[i], rva);
            return out_hits[i].hit_count <= 1u;
        });
    } else if (leaf_count > 1u) {
        std::vector<AobPattern> miss_pats;
        miss_pats.reserve(leaf_count);
        for (uint32_t i : miss_idx) {
            miss_pats.push_back(patterns_[i]);
        }
        std::vector<AobHitList> miss_hits;
        ScanPatternsTextImpl(pe, miss_pats, false, miss_hits);
        for (size_t k = 0u; k < leaf_count && k < miss_hits.size(); ++k) {
            out_hits[miss_idx[k]] = miss_hits[k];
        }
    }
    return leaf_count;
}

void MultiAobScanner::ScanBodyPatterns(const PeView& pe, std::vector<AobHitList>& out_hits) const {
    ScanPatternsTextImpl(pe, patterns_, true, out_hits);
}

AutoWildcardMask BuildAutoWildcardMask(const uint8_t* pat,
                                       size_t len,
                                       uint32_t min_fixed_bytes,
                                       const uint8_t* existing_mask) noexcept {
    AutoWildcardMask out{};
    if (!pat || len == 0u || len > 0xFFFFu) return out;

    try {
        out.mask.assign(len, static_cast<uint8_t>(1u));
        if (existing_mask) {
            for (size_t i = 0u; i < len; ++i) {
                out.mask[i] = existing_mask[i] ? static_cast<uint8_t>(1u) : static_cast<uint8_t>(0u);
            }
        }
        out.total_bytes = static_cast<uint32_t>(len);

        uint32_t newly_masked_bytes = 0u;
        size_t off = 0u;
        while (off < len) {
            const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(pat + off, len - off);
            if (ins.len == 0u || off + ins.len > len) break;

            if (existing_mask) {
                if (existing_mask[off + ins.opcode_off] == 0u) break;
                if (ins.modrm_off != 0u && existing_mask[off + ins.modrm_off] == 0u) break;
            }

            bool insn_masked = false;
            auto mask_range = [&](size_t rel_beg, size_t rel_sz) noexcept {
                if (rel_sz == 0u || rel_beg + rel_sz > ins.len) return;
                for (size_t k = 0u; k < rel_sz; ++k) {
                    uint8_t& m = out.mask[off + rel_beg + k];
                    if (m != 0u) {
                        m = 0u;
                        ++newly_masked_bytes;
                    }
                    insn_masked = true;
                }
            };

            if (ins.disp_size > 0u) {
                mask_range(ins.disp_off, ins.disp_size);
            }

            if (ins.imm_size > 0u) {
                if (ins.is_rel8_branch ||
                    ins.is_direct_call_rel32 ||
                    ins.is_direct_jmp_rel32 ||
                    ins.is_jcc_rel32) {
                    mask_range(ins.imm_off, ins.imm_size);
                } else if (ins.opcode_off > 0u && ins.modrm_off != 0u) {
                    const uint8_t prev = pat[off + ins.opcode_off - 1u];
                    const uint8_t op = pat[off + ins.opcode_off];
                    const uint8_t modrm = pat[off + ins.modrm_off];
                    if ((prev & 0xF9u) == 0x48u &&
                        (op == 0x83u || op == 0x81u) &&
                        (modrm == 0xECu || modrm == 0xC4u)) {
                        mask_range(ins.imm_off, ins.imm_size);
                    }
                }
            }

            if (insn_masked) {
                ++out.masked_insns;
            }
            off += ins.len;
        }

        uint32_t fixed = 0u;
        for (uint8_t m : out.mask) {
            if (m != 0u) ++fixed;
        }
        out.fixed_bytes = fixed;
        out.usable = (newly_masked_bytes > 0u) &&
                     (out.masked_insns > 0u) &&
                     (fixed >= min_fixed_bytes) &&
                     (static_cast<size_t>(fixed) * 2u >= len);
        return out;
    } catch (...) {
        return AutoWildcardMask{};
    }
}

namespace {

AobHitList ScanSingleAutoWildcardPass(const PeView& pe,
                                      const uint8_t* pat,
                                      const uint8_t* mask,
                                      size_t len,
                                      AutoWildcardScanMode mode) {
    AobHitList hit{};
    if (!pe.valid || !pat || len == 0u || len > 0xFFFFu) return hit;

    if (mode == AutoWildcardScanMode::EntryFirstThenText) {
        MultiAobScanner scanner;
        scanner.AddPattern(0u, pat, mask, static_cast<uint16_t>(len));
        std::vector<AobHitList> hits;
        scanner.ScanEntryPatterns(pe, hits);
        if (!hits.empty()) hit = hits[0];
        return hit;
    }

    AobPattern p{};
    p.id = 0u;
    p.bytes = pat;
    p.mask = mask;
    p.len = static_cast<uint16_t>(len);
    ComputeBestAnchor(mask, len, p.anchor_off, p.anchor_len);

    if (mode == AutoWildcardScanMode::PrimaryFnRva) {
        ScanTextLinear(pe, p, [&](uint32_t hit_rva) {
            uint32_t prim = 0u, cb = 0u, ce = 0u;
            if (pe.LookupPrimaryFunction(hit_rva, prim, cb, ce)) {
                RecordHit(hit, prim);
                return hit.hit_count <= 1u;
            }
            return true;
        });
    } else {
        ScanTextLinear(pe, p, [&](uint32_t hit_rva) {
            RecordHit(hit, hit_rva);
            return hit.hit_count <= 1u;
        });
    }
    return hit;
}

void RunModeBatchScan(const PeView& pe,
                      const std::vector<AobPattern>& pats,
                      AutoWildcardScanMode mode,
                      std::vector<AobHitList>& out_hits) {
    if (mode == AutoWildcardScanMode::EntryFirstThenText) {
        MultiAobScanner scanner;
        scanner.Reserve(pats.size());
        for (const auto& p : pats) {
            scanner.AddPattern(p.id, p.bytes, p.mask, p.len);
        }
        scanner.ScanEntryPatterns(pe, out_hits);
        return;
    }
    const bool map_to_primary = (mode == AutoWildcardScanMode::PrimaryFnRva);
    ScanPatternsTextImpl(pe, pats, map_to_primary, out_hits);
}

}

uint32_t FindUniqueAutoWildcard(const PeView& pe,
                                const uint8_t* pat,
                                size_t len,
                                const uint8_t* existing_mask,
                                bool* out_used_fallback,
                                AutoWildcardScanMode mode,
                                uint32_t min_fixed_bytes) noexcept {
    if (out_used_fallback) *out_used_fallback = false;
    if (!pe.valid || !pat || len == 0u || len > 0xFFFFu) return 0u;

    try {
        std::vector<uint8_t> exact_mask;
        const uint8_t* pass1_mask = existing_mask;
        if (!pass1_mask) {
            exact_mask.assign(len, static_cast<uint8_t>(1u));
            pass1_mask = exact_mask.data();
        }

        const AobHitList h1 = ScanSingleAutoWildcardPass(pe, pat, pass1_mask, len, mode);
        if (h1.hit_count == 1u) {
            return h1.first_rva;
        }
        if (h1.hit_count > 1u) {
            return 0u;
        }

        const AutoWildcardMask awm = BuildAutoWildcardMask(pat, len, min_fixed_bytes, existing_mask);
        if (!awm.usable) return 0u;

        const AobHitList h2 = ScanSingleAutoWildcardPass(pe, pat, awm.mask.data(), len, mode);
        if (h2.hit_count == 1u) {
            if (out_used_fallback) *out_used_fallback = true;
            return h2.first_rva;
        }
        return 0u;
    } catch (...) {
        return 0u;
    }
}

size_t BatchResolveAutoWildcardMisses(const PeView& pe,
                                      AutoWildcardBatchItem* items,
                                      size_t count,
                                      AutoWildcardScanMode mode,
                                      uint32_t min_fixed_bytes) noexcept {
    if (!pe.valid || !items || count == 0u) return 0u;

    try {
        std::vector<size_t> miss_indices;
        std::vector<AutoWildcardMask> masks;
        miss_indices.reserve(count);
        masks.reserve(count);

        for (size_t i = 0u; i < count; ++i) {
            const auto& it = items[i];
            if (it.hit_count != 0u || !it.pat || it.len == 0u || it.len > 0xFFFFu) continue;
            AutoWildcardMask awm = BuildAutoWildcardMask(it.pat, it.len, min_fixed_bytes, it.existing_mask);
            if (!awm.usable) continue;
            miss_indices.push_back(i);
            masks.push_back(std::move(awm));
        }
        if (miss_indices.empty()) return 0u;

        std::vector<AobPattern> pats;
        pats.reserve(miss_indices.size());
        for (size_t k = 0u; k < miss_indices.size(); ++k) {
            const size_t idx = miss_indices[k];
            AobPattern p{};
            p.id = static_cast<uint32_t>(k);
            p.bytes = items[idx].pat;
            p.mask = masks[k].mask.data();
            p.len = static_cast<uint16_t>(items[idx].len);
            ComputeBestAnchor(p.mask, p.len, p.anchor_off, p.anchor_len);
            pats.push_back(p);
        }

        std::vector<AobHitList> hits;
        RunModeBatchScan(pe, pats, mode, hits);

        size_t rescued = 0u;
        for (size_t k = 0u; k < miss_indices.size() && k < hits.size(); ++k) {
            AutoWildcardBatchItem& dst = items[miss_indices[k]];
            dst.hit_count = hits[k].hit_count;
            if (hits[k].hit_count == 1u) {
                dst.hit_rva = hits[k].first_rva;
                dst.used_fallback = true;
                ++rescued;
            } else {
                dst.hit_rva = 0u;
                dst.used_fallback = false;
            }
        }
        return rescued;
    } catch (...) {
        return 0u;
    }
}

size_t BatchResolveExactThenAutoWildcard(const PeView& pe,
                                         AutoWildcardBatchItem* items,
                                         size_t count,
                                         AutoWildcardScanMode mode,
                                         uint32_t min_fixed_bytes) noexcept {
    if (!pe.valid || !items || count == 0u) return 0u;

    try {
        size_t max_exact_len = 0u;
        for (size_t i = 0u; i < count; ++i) {
            items[i].hit_rva = 0u;
            items[i].hit_count = 0u;
            items[i].used_fallback = false;
            if (items[i].pat && !items[i].existing_mask && items[i].len <= 0xFFFFu && items[i].len > max_exact_len) {
                max_exact_len = items[i].len;
            }
        }

        std::vector<uint8_t> ones_mask(max_exact_len, static_cast<uint8_t>(1u));
        std::vector<AobPattern> pats;
        std::vector<size_t> pat_to_item;
        pats.reserve(count);
        pat_to_item.reserve(count);

        for (size_t i = 0u; i < count; ++i) {
            const auto& it = items[i];
            if (!it.pat || it.len == 0u || it.len > 0xFFFFu) continue;
            AobPattern p{};
            p.id = static_cast<uint32_t>(pats.size());
            p.bytes = it.pat;
            p.mask = it.existing_mask ? it.existing_mask : ones_mask.data();
            p.len = static_cast<uint16_t>(it.len);
            ComputeBestAnchor(p.mask, p.len, p.anchor_off, p.anchor_len);
            pats.push_back(p);
            pat_to_item.push_back(i);
        }
        if (pats.empty()) return 0u;

        std::vector<AobHitList> hits;
        RunModeBatchScan(pe, pats, mode, hits);

        bool any_miss = false;
        for (size_t k = 0u; k < pat_to_item.size() && k < hits.size(); ++k) {
            AutoWildcardBatchItem& dst = items[pat_to_item[k]];
            dst.hit_count = hits[k].hit_count;
            if (hits[k].hit_count == 1u) {
                dst.hit_rva = hits[k].first_rva;
            } else if (hits[k].hit_count == 0u) {
                any_miss = true;
            }
        }
        if (!any_miss) return 0u;

        return BatchResolveAutoWildcardMisses(pe, items, count, mode, min_fixed_bytes);
    } catch (...) {
        return 0u;
    }
}

uint32_t ContiguousFunctionEnd(const PeView& pe, uint32_t entry) noexcept {
    uint32_t primary = 0, begin = 0, end = 0;
    if (!entry || !pe.LookupPrimaryFunction(entry, primary, begin, end) ||
        primary != entry || begin != entry || end <= begin || end > pe.size_of_image) return 0;
    uint32_t next = 0;
    while (pe.LookupPrimaryFunction(end, primary, begin, next) && primary == entry) {
        if (begin != end || next <= end || next > pe.size_of_image) return 0;
        end = next;
    }
    return end;
}

uint32_t ResolveScopedRel32(const PeView& pe, uint32_t entry,
                            std::initializer_list<uint8_t> before,
                            std::initializer_list<uint8_t> opcode,
                            std::initializer_list<uint8_t> after,
                            uint32_t* matched_site, size_t expected_matches) noexcept {
    if (matched_site) *matched_site = 0;
    const uint32_t end = ContiguousFunctionEnd(pe, entry);
    if (!opcode.size() || opcode.size() > 11 || end <= entry ||
        !pe.IsTextRva(entry, end - entry)) return 0;
    const auto* code = pe.RvaToPtr(entry, end - entry);
    if (!code) return 0;
    const size_t size = end - entry, prefix = before.size(), disp = opcode.size();
    if (prefix > size || disp + 4 > size - prefix || after.size() > size - prefix - disp - 4) return 0;
    const size_t last = size - prefix - disp - 4 - after.size();
    if (!expected_matches || (matched_site && expected_matches != 1)) return 0;
    size_t seen = 0, cursor = 0;
    uint32_t resolved = 0, location = 0;
    for (size_t off = 0; off <= last; ++off) {
        const auto* p = code + off + prefix;
        if (*p != *opcode.begin() || std::memcmp(p, opcode.begin(), disp) ||
            (prefix && std::memcmp(code + off, before.begin(), prefix)) ||
            (after.size() && std::memcmp(p + disp + 4, after.begin(), after.size()))) continue;
        if (++seen > expected_matches || cursor > off) return 0;
        const size_t site = off + prefix;
        while (cursor < site) {
            const auto step = sig_x64::DecodeInsn(code + cursor, size - cursor);
            if (!step.len || (cursor < off && cursor + step.len > off) || cursor + step.len > site) return 0;
            cursor += step.len;
        }
        const auto ins = sig_x64::DecodeInsn(code + site, size - site);
        const bool branch = ins.is_direct_call_rel32 || ins.is_direct_jmp_rel32 || ins.is_jcc_rel32;
        if (ins.len < disp + 4 || ins.len > disp + 4 + after.size()) return 0;
        if (branch ? ins.len != disp + 4 :
            (!ins.has_rip_rel || ins.disp_off != disp || ins.disp_size != 4)) return 0;
        if (expected_matches > 1 && !ins.is_direct_call_rel32) return 0;
        location = entry + static_cast<uint32_t>(site);
        const uint32_t target = DecodeRel32Target(pe, location, static_cast<uint32_t>(disp), ins.len, branch);
        if (!target || (resolved && target != resolved)) return 0;
        resolved = target;
        cursor = site + ins.len;
    }
    if (seen != expected_matches) return 0;
    if (matched_site) *matched_site = location;
    return resolved;
}

uint32_t FindUniqueInsnSequence(const PeView& pe, uint32_t entry,
                                const uint8_t* bytes, size_t length) noexcept {
    const uint32_t begin = entry, end = ContiguousFunctionEnd(pe, entry);
    if (!bytes || !length || end <= begin || length > end - begin) return 0;
    uint32_t hit = 0;
    if (ScanScopedAob(pe, begin, end, bytes, nullptr, length, &hit, 1) != 1) return 0;
    const auto* code = pe.RvaToPtr(begin, end - begin);
    if (!code) return 0;
    const size_t first = hit - begin, stop = first + length;
    for (size_t off = 0; off < stop;) {
        const auto ins = sig_x64::DecodeInsn(code + off, end - begin - off);
        if (!ins.len || off + ins.len > stop || (off < first && off + ins.len > first)) return 0;
        off += ins.len;
    }
    return hit;
}

size_t ScanScopedAob(const PeView& pe,
                     uint32_t fn_begin,
                     uint32_t fn_end,
                     const uint8_t* pat,
                     const uint8_t* mask,
                     size_t pat_len,
                     uint32_t* out_hits,
                     size_t max_hits) {
    if (!pe.valid || !pat || pat_len == 0 || fn_end <= fn_begin) return 0;
    if (!pe.text.ContainsRva(fn_begin, fn_end - fn_begin)) return 0;
    if (fn_end - fn_begin < pat_len) return 0;

    size_t aoff = 0u;
    size_t alen = 0u;
    if (!mask) {
        aoff = 0u;
        alen = pat_len;
    } else {
        size_t cur_off = 0u;
        size_t cur_len = 0u;
        for (size_t i = 0u; i < pat_len; ++i) {
            if (mask[i] != 0u) {
                if (cur_len == 0u) cur_off = i;
                ++cur_len;
                if (cur_len > alen) {
                    aoff = cur_off;
                    alen = cur_len;
                }
            } else {
                cur_len = 0u;
            }
        }
    }
    if (alen == 0u) return 0;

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
                                        std::vector<std::vector<uint32_t>>& out_hits,
                                        size_t max_hits_per_needle) {
    out_hits.clear();
    out_hits.resize(needle_count);
    if (!pe.valid || !sec.ptr || !needles || needle_count == 0 || max_hits_per_needle == 0u) return;
    if (sec.va >= pe.size_of_image) return;
    uint32_t span = sec.SpanSize();
    const uint32_t max_span = pe.size_of_image - sec.va;
    if (span > max_span) span = max_span;
    if (span < 8u) return;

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

    const size_t qcount = span / 8u;
    const auto* qptr = reinterpret_cast<const uint64_t*>(sec.ptr);

    for (size_t i = 0; i < qcount; ++i) {
        const uint64_t v = qptr[i];
        if (v < min_needle || v > max_needle) continue;
        size_t pos = hash64(v) & mask;
        while (tbl[pos].head_idx != kEmpty) {
            if (tbl[pos].key == v) {
                const uint32_t rva = sec.va + static_cast<uint32_t>(i * 8u);
                for (uint32_t idx = tbl[pos].head_idx; idx != kEmpty; idx = dup_next[idx]) {
                    if (out_hits[idx].size() < max_hits_per_needle) out_hits[idx].push_back(rva);
                }
                break;
            }
            pos = (pos + 1) & mask;
        }
    }
}

bool BuildUnifiedCodeIndex(PeView& pe, bool allow_parallel) {
    pe.code_index.reset();
    if (!pe.valid) return false;

    std::vector<const PeSection*> exec_secs;
    auto add_exec_sec = [&](const PeSection& s) {
        if (!s.ptr || s.SpanSize() == 0u) return;
        for (const PeSection* existing : exec_secs) {
            if (existing->va == s.va) return;
        }
        exec_secs.push_back(&s);
    };
    add_exec_sec(pe.text);
    for (const auto& s : pe.all_sections) {
        if ((s.characteristics & IMAGE_SCN_MEM_EXECUTE) != 0u) {
            add_exec_sec(s);
        }
    }
    if (exec_secs.empty()) return false;

    struct CodeSpan {
        const PeSection* sec            = nullptr;
        uint32_t         beg_off        = 0u;
        uint32_t         end_off        = 0u;
        uint32_t         fn_rva         = 0u;
        uint32_t         primary_fn_rva = 0u;
        bool             in_pdata       = false;
    };

    std::vector<CodeSpan> spans;
    spans.reserve(pe.pdata_fns.size() * 2u + exec_secs.size() * 2u);

    uint64_t total_exec_bytes = 0ULL;
    for (const PeSection* sec : exec_secs) {
        const uint32_t sec_va = sec->va;
        const uint32_t sec_len = sec->SpanSize();
        const uint32_t sec_end_rva = sec_va + sec_len;
        total_exec_bytes += sec_len;

        auto it = std::lower_bound(
            pe.pdata_fns.begin(), pe.pdata_fns.end(), sec_va,
            [](const RuntimeFn& fn, uint32_t key) noexcept { return fn.begin_rva < key; });
        while (it != pe.pdata_fns.begin() && (it - 1)->end_rva > sec_va) {
            --it;
        }

        uint32_t cursor_off = 0u;
        for (; it != pe.pdata_fns.end() && it->begin_rva < sec_end_rva; ++it) {
            if (it->end_rva <= it->begin_rva) continue;
            const uint32_t fn_beg_rva = (it->begin_rva < sec_va) ? sec_va : it->begin_rva;
            const uint32_t fn_end_rva = (it->end_rva > sec_end_rva) ? sec_end_rva : it->end_rva;
            if (fn_end_rva <= fn_beg_rva) continue;

            uint32_t beg_off = fn_beg_rva - sec_va;
            const uint32_t end_off = fn_end_rva - sec_va;

            if (beg_off > cursor_off) {
                spans.push_back(CodeSpan{sec, cursor_off, beg_off, 0u, 0u, false});
            }
            if (beg_off < cursor_off) {
                beg_off = cursor_off;
            }
            if (end_off > beg_off) {
                const uint32_t prim = (it->primary_begin_rva != 0u) ? it->primary_begin_rva : it->begin_rva;
                spans.push_back(CodeSpan{sec, beg_off, end_off, it->begin_rva, prim, true});
                cursor_off = end_off;
            }
        }
        if (cursor_off < sec_len) {
            spans.push_back(CodeSpan{sec, cursor_off, sec_len, 0u, 0u, false});
        }
    }

    if (spans.empty()) return false;

    struct SpanChunk {
        size_t   beg_span = 0u;
        size_t   end_span = 0u;
        uint32_t bytes    = 0u;
    };
    static constexpr uint32_t kTargetChunkBytes = 1024u * 1024u;
    std::vector<SpanChunk> chunks;
    chunks.reserve(static_cast<size_t>(total_exec_bytes / kTargetChunkBytes) + 4u);
    {
        size_t cur_beg = 0u;
        uint32_t cur_bytes = 0u;
        for (size_t i = 0u; i < spans.size(); ++i) {
            const uint32_t slen = spans[i].end_off - spans[i].beg_off;
            if (cur_bytes >= kTargetChunkBytes && i > cur_beg) {
                chunks.push_back(SpanChunk{cur_beg, i, cur_bytes});
                cur_beg = i;
                cur_bytes = 0u;
            }
            cur_bytes += slen;
        }
        if (cur_beg < spans.size()) {
            chunks.push_back(SpanChunk{cur_beg, spans.size(), cur_bytes});
        }
    }

    const bool use_parallel = allow_parallel && pe.allow_parallel;
    const size_t num_chunks = chunks.size();
    unsigned num_threads = 1u;
    if (use_parallel && num_chunks > 1u) {
        num_threads = detail::CalcWorkerCount(pe, num_chunks);
    }

    struct ChunkTables {
        std::vector<RipXrefEntry>  rip_xrefs;
        std::vector<Imm32RefEntry> imm32_refs;
        std::vector<CallEdgeEntry> call_edges;
    };
    std::vector<ChunkTables> chunk_tables(num_chunks);
    std::atomic<size_t> next_chunk{0u};

    const uint32_t img_sz = pe.size_of_image;

    auto decode_worker = [&]() {
        for (;;) {
            const size_t c = next_chunk.fetch_add(1u, std::memory_order_relaxed);
            if (c >= num_chunks) break;

            const SpanChunk& sc = chunks[c];
            ChunkTables& tbl = chunk_tables[c];
            tbl.rip_xrefs.reserve(sc.bytes / 16u + 64u);
            tbl.imm32_refs.reserve(sc.bytes / 24u + 64u);
            tbl.call_edges.reserve(sc.bytes / 32u + 32u);

            for (size_t si = sc.beg_span; si < sc.end_span; ++si) {
                const CodeSpan& sp = spans[si];
                const uint8_t* const sec_ptr = sp.sec->ptr;
                const uint32_t sec_va = sp.sec->va;
                const uint32_t span_end = sp.end_off;
                const uint32_t span_fn_rva = sp.in_pdata ? sp.fn_rva : 0u;
                const uint32_t span_prim_rva = sp.in_pdata ? sp.primary_fn_rva : 0u;
                const uint32_t span_end_rva = sec_va + span_end;

                uint32_t off = sp.beg_off;
                bool at_pad_boundary = true;
                while (off < span_end) {
                    if (!sp.in_pdata) {
                        const uint8_t b0 = sec_ptr[off];
                        if (b0 == 0xCCu || b0 == 0x90u) {
                            ++off;
                            at_pad_boundary = true;
                            continue;
                        }
                        if (b0 == 0x00u &&
                            (at_pad_boundary || (off + 1u < span_end && sec_ptr[off + 1u] == 0x00u))) {
                            while (off < span_end && sec_ptr[off] == 0x00u) ++off;
                            at_pad_boundary = true;
                            continue;
                        }
                    }

                    const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(sec_ptr + off, span_end - off);
                    if (ins.len == 0u) {
                        ++off;
                        at_pad_boundary = true;
                        continue;
                    }

                    const uint32_t insn_rva = sec_va + off;
                    const uint8_t op = sec_ptr[off + ins.opcode_off];

                    if (ins.is_direct_call_rel32) {
                        const int64_t tgt = static_cast<int64_t>(insn_rva) + ins.len + ins.rel32;
                        if (tgt > 0 && tgt < static_cast<int64_t>(img_sz)) {
                            const uint32_t t32 = static_cast<uint32_t>(tgt);
                            if (pe.IsExecRva(t32, 1u)) {
                                tbl.rip_xrefs.push_back(
                                    RipXrefEntry{t32, insn_rva, span_fn_rva, kRipXrefCall, op, 0u, 0u});
                                tbl.call_edges.push_back(
                                    CallEdgeEntry{span_prim_rva, t32, insn_rva, 1u, {}});
                            }
                        }
                    } else if (ins.is_direct_jmp_rel32 || ins.is_jcc_rel32) {
                        const int64_t tgt = static_cast<int64_t>(insn_rva) + ins.len + ins.rel32;
                        if (tgt > 0 && tgt < static_cast<int64_t>(img_sz)) {
                            const uint32_t t32 = static_cast<uint32_t>(tgt);
                            if (pe.IsExecRva(t32, 1u)) {
                                const uint8_t kind = ins.is_direct_jmp_rel32 ? kRipXrefJmp : kRipXrefJcc;
                                tbl.rip_xrefs.push_back(
                                    RipXrefEntry{t32, insn_rva, span_fn_rva, kind, op, 0u, 0u});
                                if (!sp.in_pdata) {
                                    tbl.call_edges.push_back(
                                        CallEdgeEntry{0u, t32, insn_rva, 2u, {}});
                                } else if (t32 < sp.fn_rva || t32 >= span_end_rva) {
                                    uint32_t tgt_prim = 0u, cb = 0u, ce = 0u;
                                    if (!pe.LookupPrimaryFunction(t32, tgt_prim, cb, ce) ||
                                        tgt_prim != span_prim_rva) {
                                        tbl.call_edges.push_back(
                                            CallEdgeEntry{span_prim_rva, t32, insn_rva, 2u, {}});
                                    }
                                }
                            }
                        }
                    } else if (ins.has_rip_rel && ins.disp_size == 4u) {
                        const int64_t tgt = static_cast<int64_t>(insn_rva) + ins.len + ins.disp32;
                        if (tgt > 0 && tgt < static_cast<int64_t>(img_sz)) {
                            const uint32_t t32 = static_cast<uint32_t>(tgt);
                            uint8_t flags = 0u;
                            if (op == 0x8Du) {
                                bool is_map0_lea = true;
                                for (uint32_t p = 0u; p < ins.opcode_off; ++p) {
                                    const uint8_t pb = sec_ptr[off + p];
                                    if (pb == 0x0Fu || pb == 0xC4u || pb == 0xC5u || pb == 0x62u) {
                                        is_map0_lea = false;
                                        break;
                                    }
                                }
                                if (is_map0_lea) flags |= kRipXrefFlagMap0Lea;
                            }
                            tbl.rip_xrefs.push_back(
                                RipXrefEntry{t32, insn_rva, span_fn_rva, kRipXrefData, op, flags, 0u});
                        }
                    }

                    if (ins.imm_size == 4u &&
                        !ins.is_direct_call_rel32 &&
                        !ins.is_direct_jmp_rel32 &&
                        !ins.is_jcc_rel32) {
                        uint32_t imm = 0u;
                        std::memcpy(&imm, sec_ptr + off + ins.imm_off, 4u);
                        tbl.imm32_refs.push_back(
                            Imm32RefEntry{imm, insn_rva, span_prim_rva, op, {}});
                    }

                    if (!sp.in_pdata) {
                        bool is_map0_ins = true;
                        bool is_map1_ins = false;
                        bool has_rex_b = false;
                        for (uint32_t p = 0u; p < ins.opcode_off; ++p) {
                            const uint8_t pb = sec_ptr[off + p];
                            if (pb == 0x0Fu) {
                                is_map0_ins = false;
                                is_map1_ins = (p + 1u == ins.opcode_off);
                                break;
                            }
                            if (pb == 0xC4u || pb == 0xC5u || pb == 0x62u) {
                                is_map0_ins = false;
                                break;
                            }
                            if ((pb & 0xF0u) == 0x40u) {
                                has_rex_b = (pb & 0x01u) != 0u;
                            }
                        }
                        const bool is_ff_jmp =
                            is_map0_ins && op == 0xFFu &&
                            ins.modrm_off != 0u && ins.modrm_off < ins.len &&
                            (((sec_ptr[off + ins.modrm_off] >> 3) & 7u) == 4u ||
                             ((sec_ptr[off + ins.modrm_off] >> 3) & 7u) == 5u);
                        at_pad_boundary =
                            ins.is_direct_jmp_rel32 ||
                            is_ff_jmp ||
                            (is_map0_ins && (op == 0xC2u || op == 0xC3u || op == 0xCCu ||
                                             op == 0xEBu || (op == 0x90u && !has_rex_b))) ||
                            (is_map1_ins && (op == 0x0Bu || op == 0x1Fu));
                    }

                    off += ins.len;
                }
            }
        }
    };

    if (num_threads <= 1u) {
        decode_worker();
    } else {
        std::vector<std::thread> workers;
        try {
            workers.reserve(num_threads - 1u);
            for (unsigned t = 1u; t < num_threads; ++t) {
                workers.emplace_back(decode_worker);
            }
        } catch (...) {
        }
        decode_worker();
        for (auto& w : workers) {
            if (w.joinable()) w.join();
        }
    }

    auto idx = std::make_shared<PeCodeIndex>();
    size_t total_rip = 0u;
    size_t total_imm = 0u;
    size_t total_call = 0u;
    for (const auto& t : chunk_tables) {
        total_rip += t.rip_xrefs.size();
        total_imm += t.imm32_refs.size();
        total_call += t.call_edges.size();
    }
    idx->rip_xrefs.reserve(total_rip);
    idx->imm32_refs.reserve(total_imm);
    idx->call_edges.reserve(total_call);
    for (auto& t : chunk_tables) {
        idx->rip_xrefs.insert(idx->rip_xrefs.end(), t.rip_xrefs.begin(), t.rip_xrefs.end());
        idx->imm32_refs.insert(idx->imm32_refs.end(), t.imm32_refs.begin(), t.imm32_refs.end());
        idx->call_edges.insert(idx->call_edges.end(), t.call_edges.begin(), t.call_edges.end());
        t.rip_xrefs.clear();
        t.rip_xrefs.shrink_to_fit();
        t.imm32_refs.clear();
        t.imm32_refs.shrink_to_fit();
        t.call_edges.clear();
        t.call_edges.shrink_to_fit();
    }

    const unsigned sort_threads = use_parallel ? detail::CalcWorkerCount(pe, 8u) : 1u;

    ParallelSortVector(
        idx->rip_xrefs,
        [](const RipXrefEntry& a, const RipXrefEntry& b) noexcept {
            if (a.target_rva != b.target_rva) return a.target_rva < b.target_rva;
            return a.insn_rva < b.insn_rva;
        },
        use_parallel, sort_threads);
    idx->rip_xrefs.erase(
        std::unique(idx->rip_xrefs.begin(), idx->rip_xrefs.end(),
                    [](const RipXrefEntry& a, const RipXrefEntry& b) noexcept {
                        return a.target_rva == b.target_rva && a.insn_rva == b.insn_rva;
                    }),
        idx->rip_xrefs.end());

    ParallelSortVector(
        idx->imm32_refs,
        [](const Imm32RefEntry& a, const Imm32RefEntry& b) noexcept {
            if (a.imm32 != b.imm32) return a.imm32 < b.imm32;
            return a.insn_rva < b.insn_rva;
        },
        use_parallel, sort_threads);
    idx->imm32_refs.erase(
        std::unique(idx->imm32_refs.begin(), idx->imm32_refs.end(),
                    [](const Imm32RefEntry& a, const Imm32RefEntry& b) noexcept {
                        return a.imm32 == b.imm32 && a.insn_rva == b.insn_rva;
                    }),
        idx->imm32_refs.end());

    ParallelSortVector(
        idx->call_edges,
        [](const CallEdgeEntry& a, const CallEdgeEntry& b) noexcept {
            if (a.caller_fn_rva != b.caller_fn_rva) return a.caller_fn_rva < b.caller_fn_rva;
            return a.insn_rva < b.insn_rva;
        },
        use_parallel, sort_threads);

    pe.code_index = std::move(idx);
    return true;
}

bool BuildCallGraphCsr(const PeView& pe, CallGraphCSR& out) {
    out.Clear();
    if (!pe.valid || !pe.code_index) return false;

    const auto& edges = pe.code_index->call_edges;

    out.fn_rvas.reserve(pe.pdata_fns.size() + 64u);
    for (const auto& rf : pe.pdata_fns) {
        if (rf.end_rva <= rf.begin_rva) continue;
        const uint32_t prim = (rf.primary_begin_rva != 0u) ? rf.primary_begin_rva : rf.begin_rva;
        if (prim != 0u) {
            out.fn_rvas.push_back(prim);
        }
    }

    auto normalize_callee = [&](uint32_t rva) noexcept -> uint32_t {
        if (rva == 0u) return 0u;
        uint32_t prim = 0u, cb = 0u, ce = 0u;
        if (pe.LookupPrimaryFunction(rva, prim, cb, ce) && prim != 0u) {
            return prim;
        }
        return rva;
    };

    struct RawEdge {
        uint32_t caller_rva = 0u;
        uint32_t callee_rva = 0u;
        uint32_t insn_rva   = 0u;
    };
    std::vector<RawEdge> raw_edges;
    raw_edges.reserve(edges.size());
    for (const auto& e : edges) {
        if (e.caller_fn_rva == 0u || e.callee_rva == 0u) continue;
        const uint32_t callee_prim = normalize_callee(e.callee_rva);
        if (callee_prim == 0u) continue;
        raw_edges.push_back(RawEdge{e.caller_fn_rva, callee_prim, e.insn_rva});
        out.fn_rvas.push_back(e.caller_fn_rva);
        out.fn_rvas.push_back(callee_prim);
    }

    std::sort(out.fn_rvas.begin(), out.fn_rvas.end());
    out.fn_rvas.erase(std::unique(out.fn_rvas.begin(), out.fn_rvas.end()), out.fn_rvas.end());

    const size_t n_fns = out.fn_rvas.size();
    out.fwd_row_off.assign(n_fns + 1u, 0u);
    out.rev_row_off.assign(n_fns + 1u, 0u);
    if (n_fns == 0u || raw_edges.empty()) {
        return true;
    }

    size_t ht_cap = 16u;
    while (ht_cap < n_fns * 2u) ht_cap <<= 1u;
    const size_t ht_mask = ht_cap - 1u;
    std::vector<uint64_t> ht(ht_cap, 0ULL);

    auto hash_rva = [](uint32_t rva) noexcept -> size_t {
        uint32_t h = (rva ^ (rva >> 16)) * 0x45D9F3Bu;
        h ^= (h >> 16);
        return static_cast<size_t>(h);
    };

    for (uint32_t i = 0u; i < static_cast<uint32_t>(n_fns); ++i) {
        const uint32_t rva = out.fn_rvas[i];
        size_t slot = hash_rva(rva) & ht_mask;
        while (ht[slot] != 0ULL) {
            slot = (slot + 1u) & ht_mask;
        }
        ht[slot] = (static_cast<uint64_t>(rva) << 32) | static_cast<uint64_t>(i);
    }

    auto find_idx = [&](uint32_t rva) noexcept -> uint32_t {
        size_t slot = hash_rva(rva) & ht_mask;
        for (;;) {
            const uint64_t kv = ht[slot];
            if (kv == 0ULL) return CallGraphCSR::kInvalidIdx;
            if (static_cast<uint32_t>(kv >> 32) == rva) {
                return static_cast<uint32_t>(kv & 0xFFFFFFFFULL);
            }
            slot = (slot + 1u) & ht_mask;
        }
    };

    struct ResolvedEdge {
        uint32_t u        = 0u;
        uint32_t v        = 0u;
        uint32_t insn_rva = 0u;
    };
    std::vector<ResolvedEdge> resolved;
    resolved.reserve(raw_edges.size());

    uint32_t prev_caller_rva = 0u;
    uint32_t prev_caller_idx = CallGraphCSR::kInvalidIdx;
    for (const auto& re : raw_edges) {
        uint32_t u = CallGraphCSR::kInvalidIdx;
        if (re.caller_rva == prev_caller_rva) {
            u = prev_caller_idx;
        } else {
            u = find_idx(re.caller_rva);
            prev_caller_rva = re.caller_rva;
            prev_caller_idx = u;
        }
        const uint32_t v = find_idx(re.callee_rva);
        if (u == CallGraphCSR::kInvalidIdx || v == CallGraphCSR::kInvalidIdx) continue;
        resolved.push_back(ResolvedEdge{u, v, re.insn_rva});
        ++out.fwd_row_off[static_cast<size_t>(u) + 1u];
        ++out.rev_row_off[static_cast<size_t>(v) + 1u];
    }

    for (size_t i = 0u; i < n_fns; ++i) {
        out.fwd_row_off[i + 1u] += out.fwd_row_off[i];
        out.rev_row_off[i + 1u] += out.rev_row_off[i];
    }

    const size_t n_edges = resolved.size();
    out.fwd_callee_idx.resize(n_edges);
    out.fwd_call_insn_rva.resize(n_edges);
    out.rev_caller_idx.resize(n_edges);

    std::vector<uint32_t> fwd_cur(out.fwd_row_off.begin(), out.fwd_row_off.begin() + static_cast<ptrdiff_t>(n_fns));
    std::vector<uint32_t> rev_cur(out.rev_row_off.begin(), out.rev_row_off.begin() + static_cast<ptrdiff_t>(n_fns));

    for (const auto& re : resolved) {
        const uint32_t fi = fwd_cur[re.u]++;
        out.fwd_callee_idx[fi] = re.v;
        out.fwd_call_insn_rva[fi] = re.insn_rva;
        const uint32_t ri = rev_cur[re.v]++;
        out.rev_caller_idx[ri] = re.u;
    }

    return true;
}

void BatchFindRipXrefs(const PeView& pe,
                       const uint32_t* target_rvas,
                       size_t target_count,
                       std::vector<std::vector<RipXrefHit>>& out_hits) {
    out_hits.clear();
    out_hits.resize(target_count);
    if (!pe.valid || !target_rvas || target_count == 0) {
        return;
    }

    if (pe.code_index) {
        const PeCodeIndex& idx = *pe.code_index;
        for (size_t i = 0u; i < target_count; ++i) {
            const uint32_t r = target_rvas[i];
            if (r == 0u) continue;
            const auto range = idx.FindRipXrefs(r);
            if (range.first == range.second) continue;
            auto& dst = out_hits[i];
            dst.reserve(static_cast<size_t>(range.second - range.first));
            for (const RipXrefEntry* it = range.first; it != range.second; ++it) {
                dst.push_back(RipXrefHit{it->insn_rva, it->fn_rva, it->target_rva, it->opcode});
            }
        }
        return;
    }

    std::vector<const PeSection*> exec_secs;
    auto add_exec_sec = [&](const PeSection& s) {
        if (!s.ptr || s.SpanSize() < 5u) return;
        for (const PeSection* existing : exec_secs) {
            if (existing->va == s.va) return;
        }
        exec_secs.push_back(&s);
    };
    add_exec_sec(pe.text);
    for (const auto& s : pe.all_sections) {
        if ((s.characteristics & IMAGE_SCN_MEM_EXECUTE) != 0u) {
            add_exec_sec(s);
        }
    }
    if (exec_secs.empty()) return;

    static constexpr uint32_t kNil = 0xFFFFFFFFu;
    struct TargetSlot {
        uint32_t key;
        uint32_t head;
    };

    size_t cap = 64u;
    const size_t min_cap = target_count * 4u;
    while (cap < min_cap) cap <<= 1;
    const size_t tbl_mask = cap - 1u;

    std::vector<TargetSlot> tbl(cap, TargetSlot{0u, kNil});
    std::vector<uint32_t> dup_next(target_count, kNil);
    std::vector<uint64_t> bloom(8192u, 0ULL);

    uint32_t min_code = 0xFFFFFFFFu;
    uint32_t max_code = 0u;
    uint32_t min_data = 0xFFFFFFFFu;
    uint32_t max_data = 0u;

    for (uint32_t i = 0; i < static_cast<uint32_t>(target_count); ++i) {
        const uint32_t r = target_rvas[i];
        if (r == 0u) continue;
        if (pe.IsExecRva(r, 1u)) {
            if (r < min_code) min_code = r;
            if (r > max_code) max_code = r;
        } else {
            if (r < min_data) min_data = r;
            if (r > max_data) max_data = r;
        }

        const uint32_t h = detail::HashU32Mix(r);
        const uint32_t b1 = h & 0x7FFFFu;
        const uint32_t b2 = ((h * 0x9E3779B1u) >> 13) & 0x7FFFFu;
        bloom[b1 >> 6] |= (1ULL << (b1 & 63u));
        bloom[b2 >> 6] |= (1ULL << (b2 & 63u));

        size_t slot = static_cast<size_t>(h) & tbl_mask;
        while (tbl[slot].key != 0u && tbl[slot].key != r) {
            slot = (slot + 1u) & tbl_mask;
        }
        if (tbl[slot].key == 0u) {
            tbl[slot].key = r;
            tbl[slot].head = i;
        } else {
            dup_next[i] = tbl[slot].head;
            tbl[slot].head = i;
        }
    }

    const bool has_code = (min_code <= max_code);
    const bool has_data = (min_data <= max_data);
    if (!has_code && !has_data) return;

    const uint64_t* const bloom_ptr = bloom.data();
    const TargetSlot* const tbl_ptr = tbl.data();
    auto lookup_target = [bloom_ptr, tbl_ptr, tbl_mask](uint32_t r) noexcept -> uint32_t {
        const uint32_t h = detail::HashU32Mix(r);
        const uint32_t b1 = h & 0x7FFFFu;
        if ((bloom_ptr[b1 >> 6] & (1ULL << (b1 & 63u))) == 0ULL) return kNil;
        const uint32_t b2 = ((h * 0x9E3779B1u) >> 13) & 0x7FFFFu;
        if ((bloom_ptr[b2 >> 6] & (1ULL << (b2 & 63u))) == 0ULL) return kNil;
        size_t slot = static_cast<size_t>(h) & tbl_mask;
        while (tbl_ptr[slot].key != 0u) {
            if (tbl_ptr[slot].key == r) return tbl_ptr[slot].head;
            slot = (slot + 1u) & tbl_mask;
        }
        return kNil;
    };

    const int64_t min_code_s64 = static_cast<int64_t>(min_code);
    const int64_t max_code_s64 = static_cast<int64_t>(max_code);
    const int64_t min_data_s64 = static_cast<int64_t>(min_data);
    const int64_t max_data_s64 = static_cast<int64_t>(max_data);

    for (const PeSection* sec : exec_secs) {
        const uint8_t* t_ptr = sec->ptr;
        const uint32_t t_va  = sec->va;
        const uint32_t t_len = sec->SpanSize();
        const uint32_t scan_limit = t_len - 4u;

        static constexpr uint32_t kChunkSize = 512u * 1024u;
        const size_t num_chunks = (static_cast<size_t>(scan_limit) + kChunkSize - 1u) / kChunkSize;
        const unsigned num_threads = (num_chunks > 1u) ? detail::CalcWorkerCount(pe, num_chunks) : 1u;

        std::vector<std::vector<std::pair<uint32_t, RipXrefHit>>> chunk_hits(num_chunks);
        std::atomic<size_t> next_chunk{0};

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
                    if (has_code && ((b & 0xFEu) == 0xE8u ||
                                     ((b & 0xF0u) == 0x80u && pos >= 1u && t_ptr[pos - 1u] == 0x0Fu))) {
                        const int32_t rel = sig_x64::ReadS32(t_ptr + pos + 1u);
                        const int64_t tgt = static_cast<int64_t>(t_va) + static_cast<int64_t>(pos) + 5LL + rel;
                        if (tgt < min_code_s64 || tgt > max_code_s64) continue;
                        const uint32_t head = lookup_target(static_cast<uint32_t>(tgt));
                        if (head == kNil) continue;
                        RipXrefHit hit{};
                        if (VerifyRipXref(pe, t_ptr, t_va, t_len, pos, true, static_cast<uint32_t>(tgt), hit)) {
                            local_out.emplace_back(head, hit);
                        }
                    } else if ((b & 0xC7u) == 0x05u && pos >= 1u) {
                        const int32_t disp = sig_x64::ReadS32(t_ptr + pos + 1u);
                        const int64_t base_tgt = static_cast<int64_t>(t_va) + static_cast<int64_t>(pos) + 5LL + disp;
                        const bool in_data = has_data && (base_tgt + 4 >= min_data_s64 && base_tgt <= max_data_s64);
                        const bool in_code = has_code && (base_tgt + 4 >= min_code_s64 && base_tgt <= max_code_s64);
                        if (!in_data && !in_code) continue;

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
                            const bool cand_ok =
                                (in_data && cand_tgt >= min_data_s64 && cand_tgt <= max_data_s64) ||
                                (in_code && cand_tgt >= min_code_s64 && cand_tgt <= max_code_s64);
                            if (!cand_ok) continue;
                            const uint32_t head = lookup_target(static_cast<uint32_t>(cand_tgt));
                            if (head == kNil) continue;
                            RipXrefHit hit{};
                            if (VerifyRipXref(pe, t_ptr, t_va, t_len, pos, false,
                                              static_cast<uint32_t>(cand_tgt), hit)) {
                                local_out.emplace_back(head, hit);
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
            try {
                workers.reserve(num_threads - 1u);
                for (unsigned t = 1u; t < num_threads; ++t) {
                    workers.emplace_back(worker_fn);
                }
            } catch (...) {
            }
            worker_fn();
            for (auto& w : workers) {
                if (w.joinable()) w.join();
            }
        }

        for (size_t c = 0; c < num_chunks; ++c) {
            for (const auto& kv : chunk_hits[c]) {
                for (uint32_t idx = kv.first; idx != kNil; idx = dup_next[idx]) {
                    out_hits[idx].push_back(kv.second);
                }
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

    std::unordered_map<std::string, std::vector<std::pair<uint32_t, uint32_t>>> collected;

    for (size_t i = 0; i + 1 < qcount; ++i) {
        const uint64_t col_va = qptr[i];
        if (col_va < rdata_lo || col_va >= rdata_hi || (rdata_hi - col_va) < 24u) continue;
        const uint64_t fn0_va = qptr[i + 1];
        if (fn0_va < text_lo || fn0_va >= text_hi) continue;

        const uint32_t col_rva = static_cast<uint32_t>(col_va - pe.ptr_base);
        const uint8_t* col_ptr = pe.rdata.ptr + (col_rva - pe.rdata.va);
        uint32_t sig = 0u, col_offset = 0u, p_td = 0u, p_self = 0u;
        std::memcpy(&sig, col_ptr + 0x00, 4);
        if (sig != 1u) continue;
        std::memcpy(&p_self, col_ptr + 0x14, 4);
        if (p_self != col_rva) continue;
        std::memcpy(&col_offset, col_ptr + 0x04, 4);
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
        if (max_n > 2048u) max_n = 2048u;
        size_t nlen = 0;
        while (nlen < max_n && nm[nlen] != '\0') ++nlen;
        if (nlen < 4 || nlen == max_n) continue;

        const uint32_t vtbl_rva = pe.rdata.va + static_cast<uint32_t>((i + 1) * 8u);
        collected[std::string(nm, nlen)].emplace_back(col_offset, vtbl_rva);
    }

    by_name_.reserve(collected.size());
    for (auto& kv : collected) {
        auto& entries = kv.second;
        if (entries.size() > 1u) {
            std::stable_sort(entries.begin(), entries.end(),
                             [](const std::pair<uint32_t, uint32_t>& a,
                                const std::pair<uint32_t, uint32_t>& b) {
                                 return a.first < b.first;
                             });
        }
        std::vector<uint32_t> rvas;
        rvas.reserve(entries.size());
        for (const auto& entry : entries) {
            rvas.push_back(entry.second);
        }
        by_name_.emplace(kv.first, std::move(rvas));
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

    static constexpr uint64_t kMaxCacheBytes = 64ULL * 1024ULL * 1024ULL;
    const uint64_t expected_bytes_64 =
        static_cast<uint64_t>(sizeof(CacheHeader)) +
        (static_cast<uint64_t>(expected_rva_count) + static_cast<uint64_t>(expected_off_count)) * sizeof(uint32_t) +
        static_cast<uint64_t>(expected_extra_bytes);
    if (expected_bytes_64 > kMaxCacheBytes) return false;
    const size_t expected_bytes = static_cast<size_t>(expected_bytes_64);

    HANDLE h = CreateFileW(path.data(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;

    LARGE_INTEGER fsz{};
    if (!GetFileSizeEx(h, &fsz) || fsz.QuadPart < 0 ||
        static_cast<uint64_t>(fsz.QuadPart) != expected_bytes_64) {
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

    static constexpr uint64_t kMaxCacheBytes = 64ULL * 1024ULL * 1024ULL;
    if (rvas.size() > 0xFFFFFFFFu || offs.size() > 0xFFFFFFFFu) return false;
    const uint64_t total_bytes_64 =
        static_cast<uint64_t>(sizeof(CacheHeader)) +
        (static_cast<uint64_t>(rvas.size()) + static_cast<uint64_t>(offs.size())) * sizeof(uint32_t) +
        static_cast<uint64_t>(extra_bytes);
    if (total_bytes_64 > kMaxCacheBytes) return false;

    const size_t payload_sz = static_cast<size_t>(total_bytes_64 - sizeof(CacheHeader));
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

bool EnumerateFunctionRefs(const PeView& pe,
                           uint32_t fn_begin,
                           std::vector<FnRef>& out_refs,
                           uint32_t max_bytes) {
    out_refs.clear();
    if (!pe.valid || fn_begin == 0u) return false;

    std::vector<FnChunk> chunks;
    if (!EnumerateAllChunks(pe, fn_begin, chunks)) return false;

    auto is_in_same_fn = [&chunks](uint32_t rva) noexcept -> bool {
        for (const auto& c : chunks) {
            if (rva >= c.begin_rva && rva < c.end_rva) return true;
        }
        return false;
    };

    uint32_t remaining_budget = max_bytes;
    bool scanned_any = false;
    for (const auto& ch : chunks) {
        if (remaining_budget == 0u) break;
        if (ch.end_rva <= ch.begin_rva) continue;

        const uint32_t chunk_len = ch.end_rva - ch.begin_rva;
        const uint32_t scan_sz = (chunk_len < remaining_budget) ? chunk_len : remaining_budget;
        const uint8_t* code = pe.RvaToPtr(ch.begin_rva, scan_sz);
        if (!code) continue;
        remaining_budget -= scan_sz;
        scanned_any = true;

        uint32_t off = 0u;
        while (off < scan_sz) {
            const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(code + off, scan_sz - off);
            if (ins.len == 0u) {
                ++off;
                continue;
            }
            const uint32_t insn_rva = ch.begin_rva + off;
            if (ins.is_direct_call_rel32) {
                const int64_t tgt = static_cast<int64_t>(insn_rva) + ins.len + ins.rel32;
                if (tgt >= 0 && tgt <= 0xFFFFFFFFLL && pe.IsExecRva(static_cast<uint32_t>(tgt))) {
                    out_refs.push_back(FnRef{insn_rva, static_cast<uint32_t>(tgt), 1u});
                }
            } else if (ins.is_direct_jmp_rel32 || ins.is_jcc_rel32) {
                const int64_t tgt = static_cast<int64_t>(insn_rva) + ins.len + ins.rel32;
                if (tgt >= 0 && tgt <= 0xFFFFFFFFLL && pe.IsExecRva(static_cast<uint32_t>(tgt))) {
                    const uint32_t t32 = static_cast<uint32_t>(tgt);
                    if (!is_in_same_fn(t32)) {
                        out_refs.push_back(FnRef{insn_rva, t32, 2u});
                    }
                }
            } else if (ins.has_rip_rel && ins.disp_size == 4u) {
                const int64_t tgt = static_cast<int64_t>(insn_rva) + ins.len + ins.disp32;
                if (tgt >= 0 && tgt <= 0xFFFFFFFFLL) {
                    const uint32_t t32 = static_cast<uint32_t>(tgt);
                    if (t32 < pe.size_of_image) {
                        out_refs.push_back(FnRef{insn_rva, t32, 3u});
                    }
                }
            }
            off += ins.len;
        }
    }
    return scanned_any;
}

std::vector<uint32_t> FindFunctionsReferencingAllTargets(const PeView& pe,
                                                         const std::vector<uint32_t>& target_rvas) {
    std::vector<uint32_t> result;
    if (!pe.valid || target_rvas.empty()) return result;

    auto to_primary_rva = [&pe](uint32_t fn_begin) -> uint32_t {
        if (fn_begin == 0u) return 0u;
        uint32_t primary = 0u, cb = 0u, ce = 0u;
        if (pe.LookupPrimaryFunction(fn_begin, primary, cb, ce)) {
            return primary;
        }
        return fn_begin;
    };

    if (pe.code_index) {
        const PeCodeIndex& idx = *pe.code_index;
        std::vector<uint32_t> cur;
        {
            const uint32_t t0 = target_rvas[0];
            if (t0 == 0u) return result;
            const auto range = idx.FindRipXrefs(t0);
            for (const RipXrefEntry* it = range.first; it != range.second; ++it) {
                const uint32_t p = to_primary_rva(it->fn_rva);
                if (p != 0u) cur.push_back(p);
            }
            std::sort(cur.begin(), cur.end());
            cur.erase(std::unique(cur.begin(), cur.end()), cur.end());
        }
        for (size_t i = 1u; i < target_rvas.size() && !cur.empty(); ++i) {
            const uint32_t ti = target_rvas[i];
            if (ti == 0u) {
                cur.clear();
                break;
            }
            std::vector<uint32_t> next_set;
            const auto range = idx.FindRipXrefs(ti);
            for (const RipXrefEntry* it = range.first; it != range.second; ++it) {
                const uint32_t p = to_primary_rva(it->fn_rva);
                if (p != 0u) next_set.push_back(p);
            }
            std::sort(next_set.begin(), next_set.end());
            next_set.erase(std::unique(next_set.begin(), next_set.end()), next_set.end());

            std::vector<uint32_t> inter;
            std::set_intersection(cur.begin(), cur.end(),
                                  next_set.begin(), next_set.end(),
                                  std::back_inserter(inter));
            cur.swap(inter);
        }
        return cur;
    }

    std::vector<std::vector<RipXrefHit>> hits;
    BatchFindRipXrefs(pe, target_rvas.data(), target_rvas.size(), hits);
    if (hits.size() != target_rvas.size()) return result;

    std::vector<uint32_t> cur;
    for (const auto& h : hits[0]) {
        const uint32_t p = to_primary_rva(h.fn_begin);
        if (p != 0u) cur.push_back(p);
    }
    std::sort(cur.begin(), cur.end());
    cur.erase(std::unique(cur.begin(), cur.end()), cur.end());

    for (size_t i = 1u; i < hits.size() && !cur.empty(); ++i) {
        std::vector<uint32_t> next_set;
        for (const auto& h : hits[i]) {
            const uint32_t p = to_primary_rva(h.fn_begin);
            if (p != 0u) next_set.push_back(p);
        }
        std::sort(next_set.begin(), next_set.end());
        next_set.erase(std::unique(next_set.begin(), next_set.end()), next_set.end());

        std::vector<uint32_t> inter;
        std::set_intersection(cur.begin(), cur.end(),
                              next_set.begin(), next_set.end(),
                              std::back_inserter(inter));
        cur.swap(inter);
    }
    return cur;
}

void BatchByteAnchorScan(const PeView& pe,
                         const ByteAnchorPattern* pats,
                         size_t pat_count,
                         std::vector<std::vector<uint32_t>>& out_fn_rvas) {
    out_fn_rvas.clear();
    out_fn_rvas.resize(pat_count);
    if (!pe.valid || !pe.text.ptr || !pats || pat_count == 0u) return;

    const uint32_t text_sz = pe.text.SpanSize();
    if (text_sz < 4u) return;

    static constexpr uint32_t kNil = 0xFFFFFFFFu;
    std::vector<uint32_t> head(65536u, kNil);
    std::vector<uint32_t> next(pat_count, kNil);
    std::array<uint64_t, 1024u> occ{};
    std::vector<uint16_t> anchor_pos(pat_count, 0u);
    std::vector<uint16_t> rare_off(pat_count, 0u);
    std::vector<uint8_t>  rare_byte(pat_count, 0u);
    std::vector<uint32_t> one_byte_idx;

    std::vector<uint16_t> freq;
    const uint16_t* freq_ptr = SampleTextBigramFreq(pe.text.ptr, text_sz, pat_count, freq);

    uint32_t max_pat_len = 0u;
    size_t bucketed_count = 0u;
    for (uint32_t i = 0u; i < static_cast<uint32_t>(pat_count); ++i) {
        const auto& p = pats[i];
        if (!p.bytes || p.len == 0u || p.len > text_sz) continue;
        if (p.len == 1u) {
            one_byte_idx.push_back(i);
            continue;
        }
        uint16_t aoff = 0u;
        if (!PickBest2ByteAnchor(p.bytes, nullptr, p.len, aoff, freq_ptr)) {
            one_byte_idx.push_back(i);
            continue;
        }
        anchor_pos[i] = aoff;
        const uint16_t key = static_cast<uint16_t>(
            p.bytes[aoff] | (static_cast<uint16_t>(p.bytes[aoff + 1u]) << 8));
        next[i] = head[key];
        head[key] = i;
        occ[key >> 6] |= (1ULL << (key & 63u));

        const uint16_t r_pos = PickRareProbeExcludingPair(p.bytes, nullptr, p.len, aoff);
        rare_off[i] = r_pos;
        rare_byte[i] = p.bytes[r_pos];

        if (p.len > max_pat_len) max_pat_len = p.len;
        ++bucketed_count;
    }

    const uint8_t* const base = pe.text.ptr;
    const uint32_t text_va = pe.text.va;

    if (bucketed_count > 0u) {
        static constexpr uint32_t kChunkSize = 4u * 1024u * 1024u;
        const size_t num_chunks = (static_cast<size_t>(text_sz) + kChunkSize - 1u) / kChunkSize;
        const unsigned num_threads = (num_chunks > 1u) ? detail::CalcWorkerCount(pe, num_chunks) : 1u;

        std::vector<std::vector<std::pair<uint32_t, uint32_t>>> chunk_hits(num_chunks);
        std::atomic<size_t> next_chunk{0u};

        auto worker_fn = [&]() {
            std::vector<uint8_t> chunk_sat(pat_count, 0u);
            std::vector<std::vector<uint32_t>> local_prims(pat_count);
            for (;;) {
                const size_t c = next_chunk.fetch_add(1u, std::memory_order_relaxed);
                if (c >= num_chunks) break;

                std::fill(chunk_sat.begin(), chunk_sat.end(), static_cast<uint8_t>(0u));
                for (auto& lp : local_prims) lp.clear();

                const uint32_t chunk_beg = static_cast<uint32_t>(c * kChunkSize);
                const uint32_t chunk_end = (static_cast<uint64_t>(chunk_beg) + kChunkSize < text_sz)
                                               ? (chunk_beg + kChunkSize)
                                               : text_sz;
                const uint32_t scan_end = (static_cast<uint64_t>(chunk_end) + max_pat_len < text_sz)
                                              ? (chunk_end + max_pat_len)
                                              : text_sz;

                auto& local_out = chunk_hits[c];
                for (uint32_t pos = chunk_beg; pos + 1u < scan_end; ++pos) {
                    const uint16_t key = static_cast<uint16_t>(
                        base[pos] | (static_cast<uint16_t>(base[pos + 1u]) << 8));
                    if ((occ[key >> 6] & (1ULL << (key & 63u))) == 0ULL) continue;

                    for (uint32_t idx = head[key]; idx != kNil; idx = next[idx]) {
                        if (chunk_sat[idx]) continue;
                        const uint32_t aoff = anchor_pos[idx];
                        if (pos < aoff) continue;
                        const uint32_t cand_off = pos - aoff;
                        if (cand_off < chunk_beg || cand_off >= chunk_end) continue;
                        const auto& p = pats[idx];
                        if (cand_off + p.len > text_sz) continue;
                        if (base[cand_off + rare_off[idx]] != rare_byte[idx]) continue;
                        if (std::memcmp(base + cand_off, p.bytes, p.len) != 0) continue;

                        uint32_t primary = 0u, cb = 0u, ce = 0u;
                        if (pe.LookupPrimaryFunction(text_va + cand_off, primary, cb, ce) && primary != 0u) {
                            auto& lp = local_prims[idx];
                            if (std::find(lp.begin(), lp.end(), primary) == lp.end()) {
                                lp.push_back(primary);
                                local_out.emplace_back(idx, primary);
                                if (p.max_hits > 0u && lp.size() >= p.max_hits) {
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
            try {
                workers.reserve(num_threads - 1u);
                for (unsigned t = 1u; t < num_threads; ++t) {
                    workers.emplace_back(worker_fn);
                }
            } catch (...) {
            }
            worker_fn();
            for (auto& w : workers) {
                if (w.joinable()) w.join();
            }
        }

        for (size_t c = 0u; c < num_chunks; ++c) {
            for (const auto& kv : chunk_hits[c]) {
                const uint32_t idx = kv.first;
                const uint32_t primary = kv.second;
                const auto& p = pats[idx];
                auto& dst = out_fn_rvas[idx];
                if (p.max_hits > 0u && dst.size() >= p.max_hits) continue;
                if (std::find(dst.begin(), dst.end(), primary) == dst.end()) {
                    dst.push_back(primary);
                }
            }
        }
    }

    for (uint32_t idx : one_byte_idx) {
        const auto& p = pats[idx];
        const uint8_t b0 = p.bytes[0];
        auto& dst = out_fn_rvas[idx];
        const uint8_t* cur = base;
        const uint8_t* const end = base + text_sz;
        while (cur < end) {
            if (p.max_hits > 0u && dst.size() >= p.max_hits) break;
            const auto* hit = static_cast<const uint8_t*>(
                std::memchr(cur, b0, static_cast<size_t>(end - cur)));
            if (!hit) break;
            const uint32_t off = static_cast<uint32_t>(hit - base);
            uint32_t primary = 0u, cb = 0u, ce = 0u;
            if (pe.LookupPrimaryFunction(text_va + off, primary, cb, ce) && primary != 0u) {
                if (std::find(dst.begin(), dst.end(), primary) == dst.end()) {
                    dst.push_back(primary);
                }
            }
            cur = hit + 1;
        }
    }
}

namespace {

uint32_t FindUniqueStringRdataAutoNul(const PeView& pe, const char* str, size_t len) noexcept {
    if (!pe.valid || !str || len == 0u || !pe.rdata.ptr) return 0u;
    if (str[len - 1u] == '\0') {
        return pe.FindUniqueStringRdata(str, len);
    }
    const uint32_t span = pe.rdata.SpanSize();
    if (len >= span) return 0u;

    const uint8_t first = static_cast<uint8_t>(str[0]);
    const uint8_t* p = pe.rdata.ptr;
    const uint8_t* const end = pe.rdata.ptr + (span - len);
    uint32_t found_rva = 0u;

    while (p < end) {
        const auto* hit = static_cast<const uint8_t*>(
            std::memchr(p, first, static_cast<size_t>(end - p)));
        if (!hit) break;
        if (std::memcmp(hit, str, len) == 0 && hit[len] == 0u) {
            if (found_rva != 0u) return 0u;
            found_rva = pe.rdata.va + static_cast<uint32_t>(hit - pe.rdata.ptr);
        }
        p = hit + 1;
    }
    if (found_rva != 0u) return found_rva;
    return pe.FindUniqueStringRdata(str, len);
}

}

uint32_t ResolveRootFunctionRva(const PeView& pe, uint32_t any_rva) noexcept {
    if (!pe.valid || any_rva == 0u || pe.pdata_fns.empty()) return 0u;

    auto it = std::upper_bound(
        pe.pdata_fns.begin(), pe.pdata_fns.end(), any_rva,
        [](uint32_t val, const RuntimeFn& fn) noexcept { return val < fn.begin_rva; });
    if (it == pe.pdata_fns.begin()) return 0u;
    --it;
    if (any_rva < it->begin_rva || any_rva >= it->end_rva) return 0u;

    if (it->primary_begin_rva != 0u) {
        return it->primary_begin_rva;
    }

    uint32_t cur_begin = it->begin_rva;
    const uint8_t* const pdata = pe.pdata.ptr;
    const uint32_t psize = pe.pdata.SpanSize();
    if (!pdata || psize < 12u) return cur_begin;

    const size_t n = static_cast<size_t>(psize) / 12u;
    auto find_unwind_rva = [&](uint32_t fn_begin) noexcept -> uint32_t {
        size_t lo = 0u, hi = n;
        while (lo < hi) {
            const size_t mid = lo + (hi - lo) / 2u;
            uint32_t b = 0u;
            if (!detail::SafeCopyBytesPod(reinterpret_cast<uintptr_t>(pdata + mid * 12u), &b, sizeof(b))) {
                return 0u;
            }
            if (b != 0u && b < fn_begin) lo = mid + 1u;
            else hi = mid;
        }
        if (lo < n) {
            uint32_t rf[3]{};
            if (detail::SafeCopyBytesPod(reinterpret_cast<uintptr_t>(pdata + lo * 12u), rf, sizeof(rf)) &&
                rf[0] == fn_begin) {
                return rf[2];
            }
        }
        return 0u;
    };

    uint32_t cur_unwind = find_unwind_rva(cur_begin);
    for (int depth = 0; depth < 16; ++depth) {
        if (cur_unwind == 0u) break;
        if ((cur_unwind & 1u) != 0u) {
            const uint32_t rf_rva = cur_unwind & ~1u;
            const uint8_t* rf_ptr = pe.RvaToPtr(rf_rva, 12u);
            if (!rf_ptr) break;
            uint32_t rf[3]{};
            if (!detail::SafeCopyBytesPod(reinterpret_cast<uintptr_t>(rf_ptr), rf, sizeof(rf))) break;
            const uint32_t cb = rf[0];
            const uint32_t ce = rf[1];
            const uint32_t cu = rf[2];
            if (ce <= cb || !pe.IsExecRva(cb, 1u) || (cb == cur_begin && cu == cur_unwind)) break;
            cur_begin = cb;
            cur_unwind = cu;
            continue;
        }
        const uint8_t* ui_ptr = pe.RvaToPtr(cur_unwind, 4u);
        if (!ui_ptr) break;
        uint8_t ui[4]{};
        if (!detail::SafeCopyBytesPod(reinterpret_cast<uintptr_t>(ui_ptr), ui, sizeof(ui))) break;
        const uint8_t version = static_cast<uint8_t>(ui[0] & 0x07u);
        const uint8_t flags = static_cast<uint8_t>((ui[0] >> 3) & 0x1Fu);
        if (version != 1u && version != 2u) break;
        if ((flags & 0x04u) == 0u) break;

        const uint32_t code_count = ui[2];
        const uint32_t chain_off = 4u + (((code_count + 1u) & ~1u) * 2u);
        if (cur_unwind > 0xFFFFFFFFu - chain_off) break;
        const uint32_t rf_rva = cur_unwind + chain_off;
        const uint8_t* rf_ptr = pe.RvaToPtr(rf_rva, 12u);
        if (!rf_ptr) break;
        uint32_t rf[3]{};
        if (!detail::SafeCopyBytesPod(reinterpret_cast<uintptr_t>(rf_ptr), rf, sizeof(rf))) break;
        const uint32_t cb = rf[0];
        const uint32_t ce = rf[1];
        const uint32_t cu = rf[2];
        if (ce <= cb || !pe.IsExecRva(cb, 1u)) break;
        if (cb == cur_begin && cu == cur_unwind) break;
        cur_begin = cb;
        cur_unwind = cu;
    }
    return cur_begin;
}

uint32_t ResolveUniqueStringFn(const PeView& pe,
                               const char* str,
                               size_t len,
                               bool allow_multi_in_same_fn) noexcept {
    if (!pe.valid || !str || len == 0u) return 0u;
    const uint32_t str_rva = FindUniqueStringRdataAutoNul(pe, str, len);
    if (str_rva == 0u) return 0u;

    uint32_t unique_fn = 0u;
    uint32_t xref_count = 0u;

    if (pe.code_index) {
        const auto range = pe.code_index->FindRipXrefs(str_rva);
        for (const RipXrefEntry* it = range.first; it != range.second; ++it) {
            if (it->kind != kRipXrefData || (it->flags & kRipXrefFlagMap0Lea) == 0u) continue;
            const uint32_t root = ResolveRootFunctionRva(pe, it->insn_rva);
            if (root == 0u) return 0u;
            ++xref_count;
            if (unique_fn == 0u) {
                unique_fn = root;
            } else if (unique_fn != root || !allow_multi_in_same_fn) {
                return 0u;
            }
        }
        return (xref_count != 0u) ? unique_fn : 0u;
    }

    bool ambiguous = false;

    auto scan_exec_sec = [&](const PeSection& sec) noexcept {
        if (ambiguous || !sec.ptr) return;
        const uint8_t* const t_ptr = sec.ptr;
        const uint32_t t_va = sec.va;
        const uint32_t t_len = sec.SpanSize();
        if (t_len < 6u) return;

        const uint8_t* cur = t_ptr;
        const uint8_t* const limit = t_ptr + (t_len - 5u);
        while (cur < limit) {
            const auto* hit8d = static_cast<const uint8_t*>(
                std::memchr(cur, 0x8D, static_cast<size_t>(limit - cur)));
            if (!hit8d) break;
            const uint32_t op_off = static_cast<uint32_t>(hit8d - t_ptr);
            cur = hit8d + 1;

            if ((hit8d[1] & 0xC7u) != 0x05u) continue;

            int32_t disp32 = 0;
            std::memcpy(&disp32, hit8d + 2, sizeof(disp32));
            const int64_t tgt = static_cast<int64_t>(t_va) + static_cast<int64_t>(op_off) + 6LL +
                                static_cast<int64_t>(disp32);
            if (tgt != static_cast<int64_t>(str_rva)) continue;

            RipXrefHit hit{};
            if (!VerifyRipXref(pe, t_ptr, t_va, t_len, op_off + 1u, false, str_rva, hit)) {
                continue;
            }
            if (hit.opcode != 0x8Du) continue;

            // Reject non-map0 instructions (0F/VEX/EVEX) whose opcode byte happens to be 0x8D.
            const uint32_t insn_off = hit.insn_rva - t_va;
            bool is_map0_lea = (insn_off <= op_off);
            for (uint32_t p = insn_off; is_map0_lea && p < op_off; ++p) {
                const uint8_t b = t_ptr[p];
                if (b == 0x0Fu || b == 0xC4u || b == 0xC5u || b == 0x62u) {
                    is_map0_lea = false;
                }
            }
            if (!is_map0_lea) continue;

            const uint32_t root = ResolveRootFunctionRva(pe, hit.insn_rva);
            if (root == 0u) {
                ambiguous = true;
                return;
            }
            ++xref_count;
            if (unique_fn == 0u) {
                unique_fn = root;
            } else if (unique_fn != root || !allow_multi_in_same_fn) {
                ambiguous = true;
                return;
            }
        }
    };

    scan_exec_sec(pe.text);
    for (const auto& sec : pe.all_sections) {
        if (ambiguous) break;
        if ((sec.characteristics & IMAGE_SCN_MEM_EXECUTE) != 0u && sec.va != pe.text.va) {
            scan_exec_sec(sec);
        }
    }

    if (ambiguous || xref_count == 0u) return 0u;
    return unique_fn;
}

uint32_t DecodeRel32Target(const PeView& pe,
                           uint32_t insn_rva,
                           uint32_t disp_off,
                           uint32_t insn_len,
                           bool require_text) noexcept {
    if (!pe.valid || insn_len < 4u || disp_off > insn_len || (insn_len - disp_off) < 4u) {
        return 0u;
    }
    if (static_cast<uint64_t>(insn_rva) + static_cast<uint64_t>(insn_len) >
        static_cast<uint64_t>(pe.size_of_image)) {
        return 0u;
    }
    const uint8_t* const p = pe.RvaToPtr(insn_rva, insn_len);
    if (!p) return 0u;

    int32_t rel = 0;
    if (!detail::SafeCopyBytesPod(reinterpret_cast<uintptr_t>(p + disp_off), &rel, sizeof(rel))) {
        return 0u;
    }

    const int64_t tgt = static_cast<int64_t>(insn_rva) +
                        static_cast<int64_t>(insn_len) +
                        static_cast<int64_t>(rel);
    if (tgt <= 0 || tgt >= static_cast<int64_t>(pe.size_of_image)) {
        return 0u;
    }

    const uint32_t target_rva = static_cast<uint32_t>(tgt);
    if (require_text && !pe.IsTextRva(target_rva, 1u)) {
        return 0u;
    }
    return target_rva;
}

uint8_t ComputeSafeHookLen(const PeView& pe,
                           uint32_t rva,
                           size_t min_len,
                           size_t max_len) noexcept {
    if (!pe.valid || rva == 0u || min_len == 0u || min_len > 24u || max_len < min_len) {
        return 0u;
    }
    const size_t cap = (max_len > 24u) ? 24u : max_len;

    uint32_t avail = 0u;
    if (pe.text.ContainsRva(rva, 1u)) {
        avail = pe.text.SpanSize() - (rva - pe.text.va);
    } else {
        for (const auto& sec : pe.all_sections) {
            if ((sec.characteristics & IMAGE_SCN_MEM_EXECUTE) != 0u && sec.ContainsRva(rva, 1u)) {
                avail = sec.SpanSize() - (rva - sec.va);
                break;
            }
        }
    }
    if (avail < min_len) return 0u;

    uint32_t fn_beg = 0u, fn_end = 0u;
    if (pe.LookupFunction(rva, fn_beg, fn_end) && fn_end > rva) {
        const uint32_t fn_rem = fn_end - rva;
        if (fn_rem < avail) avail = fn_rem;
        if (avail < min_len) return 0u;
    }

    const size_t probe_len = (static_cast<size_t>(avail) < cap) ? static_cast<size_t>(avail) : cap;
    const uint8_t* const p = pe.RvaToPtr(rva, probe_len);
    if (!p) return 0u;

    uint8_t buf[24]{};
    if (!detail::SafeCopyBytesPod(reinterpret_cast<uintptr_t>(p), buf, probe_len)) {
        return 0u;
    }

    const size_t n = sig_x64::AutoComputeNearLen(buf, probe_len, min_len);
    if (n < min_len || n > cap) return 0u;
    return static_cast<uint8_t>(n);
}

uint32_t FastFindUniqueRaw(const PeView& pe,
                           const uint8_t* pat,
                           const uint8_t* mask,
                           size_t len,
                           bool allow_auto_wildcard,
                           uint32_t* out_aw_rescued) {
    if (!pe.text.ptr || !pat || len == 0u) return 0u;
    const uint8_t* const text = pe.text.ptr;
    const uint32_t tv = pe.text.va;
    const uint32_t ts = pe.text.SpanSize();
    if (len > ts) return 0u;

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
    if (!has_anchor) return 0u;

    const uint8_t anchor = pat[best_off];
    const uint32_t max_start = ts - static_cast<uint32_t>(len);
    const size_t chunk_sz = 1024u * 1024u;
    const size_t num_chunks = (static_cast<size_t>(max_start) + chunk_sz) / chunk_sz;
    const unsigned nthreads = detail::CalcWorkerCount(pe, num_chunks, 8u);

    auto scan_range = [&](uint32_t beg_start, uint32_t end_start_incl, uint32_t& out_first, uint32_t& out_cnt) {
        out_first = 0u;
        out_cnt = 0u;
        if (beg_start > end_start_incl) return;
        const uint8_t* cur = text + beg_start + best_off;
        const uint8_t* const end_ptr = text + end_start_incl + best_off + 1u;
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
                if (out_cnt == 0u) out_first = tv + s;
                ++out_cnt;
                if (out_cnt > 1u) return;
            }
            cur = hit + 1u;
        }
    };

    uint32_t tot = 0u;
    uint32_t ans = 0u;
    if (nthreads <= 1u) {
        scan_range(0u, max_start, ans, tot);
    } else {
        std::vector<uint32_t> firsts(nthreads, 0u);
        std::vector<uint32_t> cnts(nthreads, 0u);
        std::vector<std::thread> workers;
        unsigned spawned = 0u;
        const uint64_t total_starts = static_cast<uint64_t>(max_start) + 1u;
        try {
            workers.reserve(nthreads - 1u);
            for (unsigned t = 1u; t < nthreads; ++t) {
                const uint32_t b = static_cast<uint32_t>((total_starts * t) / nthreads);
                const uint32_t e = static_cast<uint32_t>((total_starts * (t + 1u)) / nthreads);
                workers.emplace_back([&, t, b, e]() {
                    if (b < e) scan_range(b, e - 1u, firsts[t], cnts[t]);
                });
                ++spawned;
            }
        } catch (...) {
        }
        const uint32_t e0 = static_cast<uint32_t>(total_starts / nthreads);
        if (e0 > 0u) scan_range(0u, e0 - 1u, firsts[0], cnts[0]);
        for (unsigned t = spawned + 1u; t < nthreads; ++t) {
            const uint32_t b = static_cast<uint32_t>((total_starts * t) / nthreads);
            const uint32_t e = static_cast<uint32_t>((total_starts * (t + 1u)) / nthreads);
            if (b < e) scan_range(b, e - 1u, firsts[t], cnts[t]);
        }
        for (auto& w : workers) {
            if (w.joinable()) w.join();
        }
        for (unsigned t = 0u; t < nthreads; ++t) {
            tot += cnts[t];
            if (cnts[t] > 0u && ans == 0u) ans = firsts[t];
        }
    }

    if (tot == 1u) return ans;
    if (tot == 0u && allow_auto_wildcard) {
        bool used_fb = false;
        const uint32_t rescued = FindUniqueAutoWildcard(
            pe, pat, len, mask, &used_fb, AutoWildcardScanMode::TextExactRva);
        if (rescued != 0u && used_fb && out_aw_rescued) {
            ++(*out_aw_rescued);
        }
        return rescued;
    }
    return 0u;
}

void ParallelRawAobCache::Add(const uint8_t* pat, const uint8_t* mask, size_t len, bool collect_all) {
    if (!pat || len == 0u || len > 0xFFFFu) return;
    const uint64_t h = ComputeHash(pat, mask, len);
    auto& bucket = by_hash[h];
    for (uint32_t idx : bucket) {
        if (EntryMatches(entries[idx], pat, mask, len)) {
            if (collect_all) entries[idx].collect_all = true;
            return;
        }
    }
    Entry e{};
    e.hash_key    = h;
    e.len         = static_cast<uint16_t>(len);
    e.data_off    = static_cast<uint32_t>(arena.size());
    e.collect_all = collect_all;
    arena.insert(arena.end(), pat, pat + len);
    if (mask) {
        e.mask_off = static_cast<uint32_t>(arena.size());
        arena.reserve(arena.size() + len);
        for (size_t i = 0u; i < len; ++i) {
            arena.push_back(mask[i] ? 1u : 0u);
        }
    }
    uint16_t best_off = 0u;
    uint32_t best_sc  = 0u;
    bool found_pair   = false;
    for (uint16_t i = 0u; i + 1u < e.len; ++i) {
        if (mask && (mask[i] == 0u || mask[i + 1u] == 0u)) continue;
        const uint32_t sc = PickByteRarityScore(pat[i]) + PickByteRarityScore(pat[i + 1u]) +
                            ((pat[i] != pat[i + 1u]) ? 2u : 0u);
        if (!found_pair || sc > best_sc) {
            best_sc = sc;
            best_off = i;
            found_pair = true;
        }
    }
    e.anchor_off = found_pair ? best_off : 0xFFFFu;
    const uint32_t idx = static_cast<uint32_t>(entries.size());
    entries.push_back(e);
    bucket.push_back(idx);
}

void ParallelRawAobCache::ScanParallel(const PeView& pe) {
    auto_wildcard_rescued = 0u;
    for (Entry& e : entries) {
        e.hit_count = 0u;
        e.first_rva = 0u;
        e.all_rvas.clear();
    }
    if (!pe.text.ptr || entries.empty()) return;
    const uint8_t* const text = pe.text.ptr;
    const uint32_t tv = pe.text.va;
    const uint32_t ts = pe.text.SpanSize();
    if (ts == 0u) return;

    const size_t n = entries.size();
    std::vector<uint32_t> head(65536u, kNil);
    std::vector<uint32_t> next(n, kNil);
    std::vector<uint32_t> fallback;
    bool has_bucketed = false;

    for (uint32_t i = 0u; i < static_cast<uint32_t>(n); ++i) {
        const Entry& e = entries[i];
        if (ts >= 2u && e.anchor_off != 0xFFFFu && e.len >= 2u) {
            const uint8_t* pb = arena.data() + e.data_off;
            const uint16_t key = static_cast<uint16_t>(pb[e.anchor_off]) |
                                 (static_cast<uint16_t>(pb[e.anchor_off + 1u]) << 8u);
            next[i] = head[key];
            head[key] = i;
            has_bucketed = true;
        } else {
            fallback.push_back(i);
        }
    }

    if (ts >= 2u && has_bucketed) {
        static constexpr uint32_t kChunkBytes = 1024u * 1024u;
        const size_t num_chunks = (static_cast<size_t>(ts - 1u) + kChunkBytes - 1u) / kChunkBytes;
        const unsigned nthreads = detail::CalcWorkerCount(pe, num_chunks, 8u);

        struct Hit { uint32_t idx; uint32_t rva; };
        std::vector<std::vector<Hit>> chunk_hits(num_chunks);
        std::atomic<size_t> next_chunk{0u};

        auto worker = [&]() {
            const uint8_t* const adata = arena.data();
            for (;;) {
                const size_t c = next_chunk.fetch_add(1u, std::memory_order_relaxed);
                if (c >= num_chunks) break;
                const uint32_t c_beg = static_cast<uint32_t>(c * kChunkBytes);
                uint32_t c_end = c_beg + kChunkBytes;
                if (c_end > ts - 1u) c_end = ts - 1u;

                auto& out_h = chunk_hits[c];
                for (uint32_t pos = c_beg; pos < c_end; ++pos) {
                    const uint16_t key = static_cast<uint16_t>(text[pos]) |
                                         (static_cast<uint16_t>(text[pos + 1u]) << 8u);
                    uint32_t idx = head[key];
                    if (idx == kNil) continue;
                    for (; idx != kNil; idx = next[idx]) {
                        const Entry& e = entries[idx];
                        if (pos < e.anchor_off) continue;
                        const uint32_t start = pos - e.anchor_off;
                        if (start + e.len > ts) continue;
                        const uint8_t* pb = adata + e.data_off;
                        if (e.mask_off == kUnmasked) {
                            if (std::memcmp(text + start, pb, e.len) != 0) continue;
                        } else {
                            const uint8_t* pm = adata + e.mask_off;
                            bool ok = true;
                            for (uint16_t j = 0u; j < e.len; ++j) {
                                if (pm[j] && text[start + j] != pb[j]) {
                                    ok = false;
                                    break;
                                }
                            }
                            if (!ok) continue;
                        }
                        out_h.push_back(Hit{idx, tv + start});
                    }
                }
            }
        };

        if (nthreads <= 1u) {
            worker();
        } else {
            std::vector<std::thread> threads;
            try {
                threads.reserve(nthreads - 1u);
                for (unsigned t = 1u; t < nthreads; ++t) {
                    threads.emplace_back(worker);
                }
            } catch (...) {
            }
            worker();
            for (auto& th : threads) {
                if (th.joinable()) th.join();
            }
        }

        for (size_t c = 0u; c < num_chunks; ++c) {
            for (const Hit& h : chunk_hits[c]) {
                Entry& e = entries[h.idx];
                if (e.hit_count == 0u) e.first_rva = h.rva;
                ++e.hit_count;
                if (e.collect_all && e.all_rvas.size() < max_collect_all) {
                    e.all_rvas.push_back(h.rva);
                }
            }
        }
    }
    for (uint32_t idx : fallback) {
        Entry& e = entries[idx];
        const uint8_t* pb = arena.data() + e.data_off;
        const uint8_t* pm = (e.mask_off == kUnmasked) ? nullptr : (arena.data() + e.mask_off);
        if (e.collect_all) {
            FastForEachRaw(pe, pb, pm, e.len, [&](uint32_t off) {
                const uint32_t rva = tv + off;
                if (e.hit_count == 0u) e.first_rva = rva;
                ++e.hit_count;
                if (e.all_rvas.size() < max_collect_all) e.all_rvas.push_back(rva);
                return true;
            });
        } else {
            FastForEachRaw(pe, pb, pm, e.len, [&](uint32_t off) {
                const uint32_t rva = tv + off;
                if (e.hit_count == 0u) e.first_rva = rva;
                ++e.hit_count;
                return e.hit_count < 2u;
            });
        }
    }

    std::vector<AutoWildcardBatchItem> items;
    std::vector<size_t> item_to_entry;
    for (size_t i = 0u; i < entries.size(); ++i) {
        const Entry& e = entries[i];
        if (e.hit_count != 0u || e.len == 0u) continue;
        if (e.collect_all && !rescue_collect_all) continue;
        AutoWildcardBatchItem it{};
        it.pat           = arena.data() + e.data_off;
        it.existing_mask = (e.mask_off == kUnmasked) ? nullptr : (arena.data() + e.mask_off);
        it.len           = e.len;
        it.hit_count     = 0u;
        items.push_back(it);
        item_to_entry.push_back(i);
    }
    if (!items.empty()) {
        const size_t rescued = BatchResolveAutoWildcardMisses(
            pe, items.data(), items.size(), AutoWildcardScanMode::TextExactRva);
        if (rescued > 0u) {
            for (size_t k = 0u; k < items.size(); ++k) {
                if (items[k].hit_count == 1u && items[k].hit_rva != 0u) {
                    Entry& e = entries[item_to_entry[k]];
                    e.hit_count = 1u;
                    e.first_rva = items[k].hit_rva;
                    ++auto_wildcard_rescued;
                    if (e.collect_all && e.all_rvas.size() < max_collect_all) {
                        e.all_rvas.push_back(items[k].hit_rva);
                    }
                }
            }
        }
    }
}

bool ParallelRawAobCache::LookupUnique(const uint8_t* pat,
                                       const uint8_t* mask,
                                       size_t len,
                                       uint32_t& out_rva) const {
    if (!pat || len == 0u || len > 0xFFFFu) return false;
    const uint64_t h = ComputeHash(pat, mask, len);
    const auto it = by_hash.find(h);
    if (it == by_hash.end()) return false;
    for (uint32_t idx : it->second) {
        if (EntryMatches(entries[idx], pat, mask, len)) {
            out_rva = (entries[idx].hit_count == 1u) ? entries[idx].first_rva : 0u;
            return true;
        }
    }
    return false;
}

const std::vector<uint32_t>* ParallelRawAobCache::LookupAll(const uint8_t* pat,
                                                            const uint8_t* mask,
                                                            size_t len) const {
    if (!pat || len == 0u || len > 0xFFFFu) return nullptr;
    const uint64_t h = ComputeHash(pat, mask, len);
    const auto it = by_hash.find(h);
    if (it == by_hash.end()) return nullptr;
    for (uint32_t idx : it->second) {
        if (EntryMatches(entries[idx], pat, mask, len) && entries[idx].collect_all) {
            return &entries[idx].all_rvas;
        }
    }
    return nullptr;
}

}
