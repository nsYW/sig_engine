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
#include <intrin.h>
#include <limits>
#include <thread>
#include <utility>

namespace sig_engine {

namespace {

bool SafeReadPeLayoutPod(uintptr_t base,
                         uint32_t& out_lfanew,
                         uint32_t& out_sec_end,
                         uint32_t& out_export_rva,
                         uint32_t& out_export_sz) noexcept {
    out_lfanew = 0u;
    out_sec_end = 0u;
    out_export_rva = 0u;
    out_export_sz = 0u;
    if (!base) return false;
    __try {
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
        if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
        if (dos->e_lfanew < 0 || dos->e_lfanew > 0x10000) return false;
        const uint32_t lfanew = static_cast<uint32_t>(dos->e_lfanew);
        const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE) return false;
        if (nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64) return false;
        if (nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return false;
        const uint16_t num_secs = nt->FileHeader.NumberOfSections;
        if (num_secs == 0u || num_secs > 128u) return false;
        const size_t sec_off = static_cast<size_t>(lfanew) +
                               offsetof(IMAGE_NT_HEADERS64, OptionalHeader) +
                               nt->FileHeader.SizeOfOptionalHeader;
        const size_t sec_end = sec_off + static_cast<size_t>(num_secs) * sizeof(IMAGE_SECTION_HEADER);
        if (sec_end > 0x20000u) return false;

        out_lfanew = lfanew;
        out_sec_end = static_cast<uint32_t>(sec_end);
        if (nt->OptionalHeader.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_EXPORT) {
            const auto& exp = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
            out_export_rva = exp.VirtualAddress;
            out_export_sz = exp.Size;
        }
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

constexpr uint32_t kSha256K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

inline uint32_t Rotr32(uint32_t x, unsigned n) noexcept {
    return (x >> n) | (x << (32u - n));
}

inline uint32_t LoadBe32(const uint8_t* p) noexcept {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

inline void StoreBe32(uint8_t* p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>((v >> 24) & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[3] = static_cast<uint8_t>(v & 0xFFu);
}

void Sha256CompressBlock(uint32_t state[8], const uint8_t block[64]) noexcept {
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = LoadBe32(block + static_cast<size_t>(i) * 4u);
    }
    for (int i = 16; i < 64; ++i) {
        const uint32_t s0 = Rotr32(w[i - 15], 7) ^ Rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        const uint32_t s1 = Rotr32(w[i - 2], 17) ^ Rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = state[0];
    uint32_t b = state[1];
    uint32_t c = state[2];
    uint32_t d = state[3];
    uint32_t e = state[4];
    uint32_t f = state[5];
    uint32_t g = state[6];
    uint32_t h = state[7];

    for (int i = 0; i < 64; ++i) {
        const uint32_t S1 = Rotr32(e, 6) ^ Rotr32(e, 11) ^ Rotr32(e, 25);
        const uint32_t ch = (e & f) ^ ((~e) & g);
        const uint32_t temp1 = h + S1 + ch + kSha256K[i] + w[i];
        const uint32_t S0 = Rotr32(a, 2) ^ Rotr32(a, 13) ^ Rotr32(a, 22);
        const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        const uint32_t temp2 = S0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;
}

inline int HexCharToNibble(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

// Odd primes >= 3 (coprime to 2^64) for multiplicative SPP64 hashing.
constexpr uint64_t kSppPrimes[64] = {
      3ULL,   5ULL,   7ULL,  11ULL,  13ULL,  17ULL,  19ULL,  23ULL,
     29ULL,  31ULL,  37ULL,  41ULL,  43ULL,  47ULL,  53ULL,  59ULL,
     61ULL,  67ULL,  71ULL,  73ULL,  79ULL,  83ULL,  89ULL,  97ULL,
    101ULL, 103ULL, 107ULL, 109ULL, 113ULL, 127ULL, 131ULL, 137ULL,
    139ULL, 149ULL, 151ULL, 157ULL, 163ULL, 167ULL, 173ULL, 179ULL,
    181ULL, 191ULL, 193ULL, 197ULL, 199ULL, 211ULL, 223ULL, 227ULL,
    229ULL, 233ULL, 239ULL, 241ULL, 251ULL, 257ULL, 263ULL, 269ULL,
    271ULL, 277ULL, 281ULL, 283ULL, 293ULL, 307ULL, 311ULL, 313ULL
};

struct DecodedX64Ex {
    sig_x64::InsnInfo base{};
    uint8_t map       = 0;    // 0=1B, 1=0F, 2=0F38, 3=0F3A
    uint8_t op        = 0;
    uint8_t mod       = 0;
    uint8_t reg_field = 0;    // 0..15 (includes REX.R)
    uint8_t rm_field  = 0;    // 0..15 (includes REX.B)
    uint8_t modrm_reg = 0;    // raw 0..7 (opcode extension)
    uint8_t vex_pp    = 0;    // 0=none, 1=66, 2=F3, 3=F2
    uint8_t vex_vvvv  = 0xFF;
    uint8_t evex_ll   = 0;
    bool    has_66    = false;
    bool    has_f2    = false;
    bool    has_f3    = false;
    bool    has_lock  = false;
    bool    has_rex   = false;
    bool    rex_w     = false;
    bool    rex_r     = false;
    bool    rex_x     = false;
    bool    rex_b     = false;
    bool    is_vex    = false;
    bool    vex_l     = false;
    bool    is_mem        = false;
    bool    has_index     = false;
    uint8_t sib_scale     = 0;    // 1, 2, 4, or 8 when has_index is true
    uint8_t sib_index_reg = 0xFF; // 0..15 (includes REX.X) when has_index is true
};

DecodedX64Ex DecodeEx(const uint8_t* code, size_t max_len) noexcept {
    DecodedX64Ex ex{};
    ex.base = sig_x64::DecodeInsn(code, max_len);
    if (ex.base.len == 0u) return ex;

    size_t pos = 0u;
    const size_t lim = ex.base.len;
    while (pos < lim) {
        const uint8_t b = code[pos];
        if (b == 0x66u) { ex.has_66 = true; ++pos; }
        else if (b == 0x67u) { ++pos; }
        else if (b == 0xF2u) { ex.has_f2 = true; ++pos; }
        else if (b == 0xF3u) { ex.has_f3 = true; ++pos; }
        else if (b == 0xF0u) { ex.has_lock = true; ++pos; }
        else if (b == 0x26u || b == 0x2Eu || b == 0x36u || b == 0x3Eu ||
                 b == 0x64u || b == 0x65u) {
            ++pos;
        } else {
            break;
        }
    }

    while (pos < lim && (code[pos] & 0xF0u) == 0x40u) {
        const uint8_t rex = code[pos++];
        ex.has_rex = true;
        ex.rex_w = (rex & 0x08u) != 0u;
        ex.rex_r = (rex & 0x04u) != 0u;
        ex.rex_x = (rex & 0x02u) != 0u;
        ex.rex_b = (rex & 0x01u) != 0u;
    }

    if (pos < ex.base.opcode_off) {
        if (code[pos] == 0xC5u && pos + 2u <= ex.base.opcode_off) {
            ex.is_vex = true;
            ex.map = 1u;
            const uint8_t b1 = code[pos + 1u];
            ex.rex_r = (b1 & 0x80u) == 0u;
            ex.vex_vvvv = static_cast<uint8_t>((~(b1 >> 3u)) & 0x0Fu);
            ex.vex_l = (b1 & 0x04u) != 0u;
            ex.vex_pp = static_cast<uint8_t>(b1 & 0x03u);
        } else if (code[pos] == 0xC4u && pos + 3u <= ex.base.opcode_off) {
            ex.is_vex = true;
            const uint8_t b1 = code[pos + 1u];
            const uint8_t b2 = code[pos + 2u];
            ex.map = static_cast<uint8_t>(b1 & 0x1Fu);
            ex.rex_r = (b1 & 0x80u) == 0u;
            ex.rex_x = (b1 & 0x40u) == 0u;
            ex.rex_b = (b1 & 0x20u) == 0u;
            ex.rex_w = (b2 & 0x80u) != 0u;
            ex.vex_vvvv = static_cast<uint8_t>((~(b2 >> 3u)) & 0x0Fu);
            ex.vex_l = (b2 & 0x04u) != 0u;
            ex.vex_pp = static_cast<uint8_t>(b2 & 0x03u);
        } else if (code[pos] == 0x62u && pos + 4u <= ex.base.opcode_off) {
            ex.is_vex = true;
            const uint8_t b1 = code[pos + 1u];
            const uint8_t b2 = code[pos + 2u];
            const uint8_t b3 = code[pos + 3u];
            ex.map = static_cast<uint8_t>(b1 & 0x07u);
            ex.rex_r = (b1 & 0x80u) == 0u;
            ex.rex_x = (b1 & 0x40u) == 0u;
            ex.rex_b = (b1 & 0x20u) == 0u;
            ex.rex_w = (b2 & 0x80u) != 0u;
            ex.vex_vvvv = static_cast<uint8_t>((~(b2 >> 3u)) & 0x0Fu);
            ex.vex_pp = static_cast<uint8_t>(b2 & 0x03u);
            ex.evex_ll = static_cast<uint8_t>((b3 >> 5) & 3u);
            ex.vex_l = (ex.evex_ll != 0u);
        } else if (code[pos] == 0x0Fu) {
            if (pos + 2u == ex.base.opcode_off && code[pos + 1u] == 0x38u) ex.map = 2u;
            else if (pos + 2u == ex.base.opcode_off && code[pos + 1u] == 0x3Au) ex.map = 3u;
            else ex.map = 1u;
        }
    }

    ex.op = code[ex.base.opcode_off];
    if (ex.base.modrm_off != 0u && ex.base.modrm_off < lim) {
        const uint8_t modrm = code[ex.base.modrm_off];
        ex.mod = static_cast<uint8_t>((modrm >> 6) & 3u);
        ex.modrm_reg = static_cast<uint8_t>((modrm >> 3) & 7u);
        const uint8_t rm = static_cast<uint8_t>(modrm & 7u);
        ex.reg_field = static_cast<uint8_t>(ex.modrm_reg | (ex.rex_r ? 8u : 0u));
        ex.rm_field = static_cast<uint8_t>(rm | (ex.rex_b ? 8u : 0u));
        ex.is_mem = (ex.mod != 3u);
        if (ex.is_mem && rm == 4u && static_cast<size_t>(ex.base.modrm_off) + 1u < lim) {
            const uint8_t sib = code[ex.base.modrm_off + 1u];
            const uint8_t sib_idx = static_cast<uint8_t>(((sib >> 3) & 7u) | (ex.rex_x ? 8u : 0u));
            ex.has_index = (sib_idx != 4u);
            if (ex.has_index) {
                ex.sib_scale = static_cast<uint8_t>(1u << ((sib >> 6) & 3u));
                ex.sib_index_reg = sib_idx;
            }
        }
    }
    return ex;
}

// Classify instruction into [0..63] for SPP64, or -1 to ignore (NOP / INT3 / ENDBR64 padding).
int ClassifyInsnForSpp64(const DecodedX64Ex& ex) noexcept {
    if (ex.base.len == 0u) return -1;
    if (ex.base.is_endbr64) return -1; // Ignore CET ENDBR64/ENDBR32 so /cetcompat doesn't perturb SPP64
    const uint8_t op = ex.op;

    if (!ex.is_vex && ex.map == 0u) {
        if (op == 0x90u && !ex.rex_b) {
            if (ex.has_f3) return 63; // PAUSE (F3 90) preserved in dedicated bucket
            return -1;                // NOP / 66 90 padding
        }
        if (op == 0xCCu) return -1;              // INT3 padding
        if (ex.has_lock) return 60;              // atomic LOCK op

        if (op == 0xE8u) return 0;               // CALL rel32
        if (op == 0xE9u || op == 0xEBu) return 1;// JMP rel
        if (op >= 0x70u && op <= 0x7Fu) return 2;// Jcc rel8
        if (op == 0xC2u || op == 0xC3u) return 3;// RET
        if (op == 0x8Du) return 4;               // LEA
        if (op == 0x8Bu || op == 0x8Au) return ex.is_mem ? 5 : 6;   // MOV load / reg
        if (op == 0x89u || op == 0x88u) return ex.is_mem ? 7 : 6;   // MOV store / reg
        if (op == 0xC6u || op == 0xC7u) return ex.is_mem ? 8 : 9;   // MOV mem/reg, imm
        if ((op >= 0xB0u && op <= 0xBFu)) return 9;                 // MOV reg, imm
        if (op == 0x63u) return 10;                                 // MOVSXD
        if (op >= 0x50u && op <= 0x57u) return 11;                  // PUSH reg
        if (op >= 0x58u && op <= 0x5Fu) return 12;                  // POP reg
        if (op == 0x68u || op == 0x6Au) return 11;                  // PUSH imm
        if (op == 0x84u || op == 0x85u || op == 0xA8u || op == 0xA9u) return 13; // TEST
        if (op >= 0x38u && op <= 0x3Du) return 14;                  // CMP
        if (op <= 0x05u) return 15;                                 // ADD
        if (op >= 0x08u && op <= 0x0Du) return 16;                  // OR
        if (op >= 0x10u && op <= 0x1Du) return 17;                  // ADC/SBB
        if (op >= 0x20u && op <= 0x25u) return 18;                  // AND
        if (op >= 0x28u && op <= 0x2Du) return 19;                  // SUB
        if (op >= 0x30u && op <= 0x35u) return 20;                  // XOR
        if (op == 0x80u || op == 0x81u || op == 0x83u) {
            switch (ex.modrm_reg) {
                case 0: return 15; // ADD imm
                case 1: return 16; // OR imm
                case 2: case 3: return 17; // ADC/SBB
                case 4: return 18; // AND imm
                case 5: return 19; // SUB imm
                case 6: return 20; // XOR imm
                case 7: return 14; // CMP imm
                default: return 21;
            }
        }
        if (op == 0x69u || op == 0x6Bu) return 22;                  // IMUL imm
        if (op == 0xC0u || op == 0xC1u || (op >= 0xD0u && op <= 0xD3u)) return 23; // SHIFT/ROT
        if (op == 0xF6u || op == 0xF7u) {
            if (ex.modrm_reg <= 1u) return 13;                      // TEST imm
            if (ex.modrm_reg == 2u || ex.modrm_reg == 3u) return 24;// NOT/NEG
            return 25;                                              // MUL/IMUL/DIV/IDIV
        }
        if (op == 0xFEu) return 26;                                 // INC/DEC8
        if (op == 0xFFu) {
            if (ex.modrm_reg <= 1u) return 26;                      // INC/DEC
            if (ex.modrm_reg == 2u || ex.modrm_reg == 3u) return 27;// CALL indirect
            if (ex.modrm_reg == 4u || ex.modrm_reg == 5u) return 28;// JMP indirect
            return 11;                                              // PUSH mem
        }
        if (op == 0x98u || op == 0x99u) return 29;                  // CDQE/CQO
        if (op == 0x86u || op == 0x87u || (op >= 0x90u && op <= 0x97u)) return 30; // XCHG
        if (op >= 0xA4u && op <= 0xAFu) return 31;                  // String ops (MOVS/STOS/CMPS)
        return 32 + static_cast<int>(op & 3u);
    }

    if (!ex.is_vex && ex.map == 1u) {
        if (op == 0x1Fu) return -1;                                 // multi-byte NOP
        if (op >= 0x80u && op <= 0x8Fu) return 2;                   // Jcc rel32 (same class as Jcc rel8)
        if (op >= 0x40u && op <= 0x4Fu) return 36;                  // CMOVcc
        if (op >= 0x90u && op <= 0x9Fu) return 37;                  // SETcc
        if (op == 0xB6u || op == 0xB7u) return 38;                  // MOVZX
        if (op == 0xBEu || op == 0xBFu) return 39;                  // MOVSX
        if (op == 0xAFu) return 22;                                 // IMUL
        if (op == 0xBCu || op == 0xBDu || op == 0xB8u) return 40;   // BSF/BSR/POPCNT/TZCNT
        if (op == 0xA3u || op == 0xABu || op == 0xB3u || op == 0xBAu || op == 0xBBu) return 41; // BT*
        if (op == 0xA4u || op == 0xA5u || op == 0xACu || op == 0xADu) return 42; // SHLD/SHRD
        if (op == 0xB0u || op == 0xB1u || op == 0xC0u || op == 0xC1u) return 60; // CMPXCHG/XADD
        if (op == 0x10u || op == 0x28u || op == 0x6Eu || op == 0x6Fu) return 43; // SSE load/mov
        if (op == 0x11u || op == 0x29u || op == 0x7Eu || op == 0x7Fu || op == 0xD6u) return 44; // SSE store/mov
        if (op == 0x2Eu || op == 0x2Fu || op == 0xC2u) return 45;   // SSE cmp
        if (op == 0x2Au || op == 0x2Cu || op == 0x2Du || op == 0x5Au || op == 0x5Bu) return 46; // SSE cvt
        if (op >= 0x51u && op <= 0x5Fu) return 47 + static_cast<int>(op & 3u); // SSE arith
        if (op >= 0xC8u && op <= 0xCFu) return 51;                  // BSWAP
        return 52 + static_cast<int>(op & 3u);
    }

    if (ex.is_vex) {
        if (op == 0x10u || op == 0x28u || op == 0x6Eu || op == 0x6Fu) return 56;
        if (op == 0x11u || op == 0x29u || op == 0x7Eu || op == 0x7Fu || op == 0xD6u) return 57;
        if (op == 0x2Eu || op == 0x2Fu || op == 0xC2u) return 58;
        return 59;
    }

    return 61 + static_cast<int>(op & 1u);
}

inline bool CheckedAddS32(int32_t a, int32_t b, int32_t& out) noexcept {
    const int64_t sum = static_cast<int64_t>(a) + static_cast<int64_t>(b);
    if (sum < std::numeric_limits<int32_t>::min() || sum > std::numeric_limits<int32_t>::max()) {
        return false;
    }
    out = static_cast<int32_t>(sum);
    return true;
}

inline bool AffineValEquals(const AffineVal& a, const AffineVal& b) noexcept {
    return a.kind == b.kind &&
           a.root_reg == b.root_reg &&
           a.deref_lvl == b.deref_lvl &&
           a.off[0] == b.off[0] &&
           a.off[1] == b.off[1] &&
           a.off[2] == b.off[2] &&
           a.stride == b.stride;
}

inline bool IsPowerOfTwoSibScale(uint8_t scale) noexcept {
    return scale == 1u || scale == 2u || scale == 4u || scale == 8u;
}

inline bool IsStrideEligibleBase(const AffineVal& v) noexcept {
    return (v.kind == AffineBaseKind::ArgReg || v.kind == AffineBaseKind::Deref1) &&
           v.stride == 0u;
}

inline uint8_t NormalizeGpr8(uint8_t r, bool has_rex) noexcept {
    if (!has_rex && r >= 4u && r <= 7u) return static_cast<uint8_t>(r - 4u);
    return r;
}

struct AffineStackSlot {
    bool      used      = false;
    int64_t   frame_off = 0;
    AffineVal val{};
};

struct AffineState {
    AffineVal       gpr[BoundedAffineSlicer::kNumGprs]{};
    AffineStackSlot stack[BoundedAffineSlicer::kNumStackSlots]{};
    uint32_t        next_evict    = 0u;
    int64_t         rsp_delta     = 0;
    int64_t         rbp_delta     = 0;
    bool            has_rbp_frame = false;
    bool            rsp_valid     = true;

    void InvalidateAllStack() noexcept {
        for (size_t i = 0; i < BoundedAffineSlicer::kNumStackSlots; ++i) {
            stack[i].used = false;
        }
    }

    void InvalidateStackRange(int64_t foff, uint8_t access_sz) noexcept {
        const int64_t w_lo = foff;
        const int64_t w_hi = foff + ((access_sz > 0u) ? static_cast<int64_t>(access_sz) : 8LL);
        for (size_t i = 0; i < BoundedAffineSlicer::kNumStackSlots; ++i) {
            if (!stack[i].used) continue;
            const int64_t s_lo = stack[i].frame_off;
            const int64_t s_hi = s_lo + 8LL;
            if (w_lo < s_hi && s_lo < w_hi) {
                stack[i].used = false;
            }
        }
    }

    void StoreStack(int64_t foff, const AffineVal& v) noexcept {
        if (v.kind == AffineBaseKind::Unknown) {
            InvalidateStackRange(foff, 8u);
            return;
        }
        size_t free_idx = BoundedAffineSlicer::kNumStackSlots;
        for (size_t i = 0; i < BoundedAffineSlicer::kNumStackSlots; ++i) {
            if (stack[i].used && stack[i].frame_off == foff) {
                stack[i].val = v;
                return;
            }
            if (!stack[i].used && free_idx == BoundedAffineSlicer::kNumStackSlots) {
                free_idx = i;
            }
        }
        const size_t slot = (free_idx < BoundedAffineSlicer::kNumStackSlots)
                                ? free_idx
                                : (next_evict++ % BoundedAffineSlicer::kNumStackSlots);
        stack[slot].used = true;
        stack[slot].frame_off = foff;
        stack[slot].val = v;
    }

    AffineVal LoadStack(int64_t foff) const noexcept {
        for (size_t i = 0; i < BoundedAffineSlicer::kNumStackSlots; ++i) {
            if (stack[i].used && stack[i].frame_off == foff) {
                return stack[i].val;
            }
        }
        return AffineVal{};
    }

    void ClobberWin64Volatile() noexcept {
        static constexpr uint8_t kVolatile[7] = {0u, 1u, 2u, 8u, 9u, 10u, 11u};
        for (uint8_t r : kVolatile) {
            gpr[r] = AffineVal{};
        }
    }
};

inline bool SameAffinePrefix(const AffineVal& a, const AffineVal& b) noexcept {
    if (a.kind != b.kind || a.root_reg != b.root_reg || a.deref_lvl != b.deref_lvl) {
        return false;
    }
    if (a.deref_lvl > 2u) return false;
    for (uint8_t k = 0u; k < a.deref_lvl; ++k) {
        if (a.off[k] != b.off[k]) return false;
    }
    return true;
}

bool JoinAffineVal(AffineVal& dst, const AffineVal& src, bool is_back_edge) noexcept {
    if (dst.kind == AffineBaseKind::Unknown) return false;
    if (src.kind == AffineBaseKind::Unknown) {
        dst = AffineVal{};
        return true;
    }
    if (AffineValEquals(dst, src)) return false;

    if (SameAffinePrefix(dst, src)) {
        const uint8_t l = dst.deref_lvl;
        const int64_t diff64 = static_cast<int64_t>(src.off[l]) - static_cast<int64_t>(dst.off[l]);
        const uint64_t adiff = (diff64 < 0)
                                   ? static_cast<uint64_t>(-diff64)
                                   : static_cast<uint64_t>(diff64);
        if (dst.stride > 0u && src.stride == 0u) {
            if ((adiff % dst.stride) == 0ULL) return false;
        } else if (dst.stride == 0u && src.stride > 0u) {
            if ((adiff % src.stride) == 0ULL) {
                dst = src;
                return true;
            }
        } else if (dst.stride > 0u && src.stride == dst.stride) {
            if ((adiff % dst.stride) == 0ULL) return false;
        } else if (is_back_edge && dst.stride == 0u && src.stride == 0u) {
            if (adiff >= 1ULL && adiff <= 4096ULL) {
                dst.stride = static_cast<uint32_t>(adiff);
                return true;
            }
        }
    }

    dst = AffineVal{};
    return true;
}

bool JoinAffineState(AffineState& dst, const AffineState& src, bool is_back_edge) noexcept {
    bool changed = false;
    for (size_t r = 0u; r < BoundedAffineSlicer::kNumGprs; ++r) {
        if (JoinAffineVal(dst.gpr[r], src.gpr[r], is_back_edge)) {
            changed = true;
        }
    }
    if (dst.rsp_valid) {
        if (!src.rsp_valid || dst.rsp_delta != src.rsp_delta) {
            dst.rsp_valid = false;
            dst.InvalidateAllStack();
            changed = true;
        } else {
            for (size_t i = 0u; i < BoundedAffineSlicer::kNumStackSlots; ++i) {
                if (!dst.stack[i].used) continue;
                const AffineVal sv = src.LoadStack(dst.stack[i].frame_off);
                if (sv.kind == AffineBaseKind::Unknown) {
                    dst.stack[i].used = false;
                    changed = true;
                } else if (JoinAffineVal(dst.stack[i].val, sv, is_back_edge)) {
                    if (dst.stack[i].val.kind == AffineBaseKind::Unknown) {
                        dst.stack[i].used = false;
                    }
                    changed = true;
                }
            }
        }
    }
    if (dst.has_rbp_frame) {
        if (!src.has_rbp_frame || dst.rbp_delta != src.rbp_delta) {
            dst.has_rbp_frame = false;
            changed = true;
        }
    }
    return changed;
}

void ClassifyMemAccess(const DecodedX64Ex& ex, uint8_t& out_size, bool& out_is_write) noexcept {
    out_size = 0u;
    out_is_write = false;
    if (!ex.is_mem) return;

    const uint8_t op = ex.op;
    const uint8_t gp_sz = ex.rex_w ? 8u : (ex.has_66 ? 2u : 4u);

    if (!ex.is_vex && ex.map == 0u) {
        if (op == 0x8Du) { // LEA
            out_size = 0u;
            out_is_write = false;
            return;
        }
        if (op == 0x88u) { out_size = 1u; out_is_write = true; return; }
        if (op == 0x89u) { out_size = gp_sz; out_is_write = true; return; }
        if (op == 0x8Au) { out_size = 1u; out_is_write = false; return; }
        if (op == 0x8Bu) { out_size = gp_sz; out_is_write = false; return; }
        if (op == 0xC6u) { out_size = 1u; out_is_write = true; return; }
        if (op == 0xC7u) { out_size = gp_sz; out_is_write = true; return; }
        if (op == 0x63u) { out_size = 4u; out_is_write = false; return; }
        if (op == 0x69u || op == 0x6Bu) { out_size = gp_sz; out_is_write = false; return; }
        if (op < 0x40u) {
            const uint8_t low = static_cast<uint8_t>(op & 7u);
            const bool is_cmp = (op >= 0x38u);
            if (low == 0u) { out_size = 1u; out_is_write = !is_cmp; return; }
            if (low == 1u) { out_size = gp_sz; out_is_write = !is_cmp; return; }
            if (low == 2u) { out_size = 1u; out_is_write = false; return; }
            if (low == 3u) { out_size = gp_sz; out_is_write = false; return; }
        }
        if (op == 0x80u) { out_size = 1u; out_is_write = (ex.modrm_reg != 7u); return; }
        if (op == 0x81u || op == 0x83u) { out_size = gp_sz; out_is_write = (ex.modrm_reg != 7u); return; }
        if (op == 0x84u) { out_size = 1u; out_is_write = false; return; }
        if (op == 0x85u) { out_size = gp_sz; out_is_write = false; return; }
        if (op == 0x86u) { out_size = 1u; out_is_write = true; return; }
        if (op == 0x87u) { out_size = gp_sz; out_is_write = true; return; }
        if (op == 0xC0u || op == 0xD0u || op == 0xD2u) { out_size = 1u; out_is_write = true; return; }
        if (op == 0xC1u || op == 0xD1u || op == 0xD3u) { out_size = gp_sz; out_is_write = true; return; }
        if (op == 0xF6u) { out_size = 1u; out_is_write = (ex.modrm_reg >= 2u && ex.modrm_reg <= 3u); return; }
        if (op == 0xF7u) { out_size = gp_sz; out_is_write = (ex.modrm_reg >= 2u && ex.modrm_reg <= 3u); return; }
        if (op == 0xFEu) { out_size = 1u; out_is_write = true; return; }
        if (op == 0xFFu) {
            if (ex.modrm_reg <= 1u) { out_size = gp_sz; out_is_write = true; return; }
            out_size = 8u;
            out_is_write = false;
            return;
        }
        if (op == 0x8Fu) { out_size = 8u; out_is_write = true; return; }
        return;
    }

    if (!ex.is_vex && ex.map == 1u) {
        if (op == 0xB6u || op == 0xBEu) { out_size = 1u; out_is_write = false; return; }
        if (op == 0xB7u || op == 0xBFu) { out_size = 2u; out_is_write = false; return; }
        if ((op >= 0x40u && op <= 0x4Fu) || op == 0xAFu || op == 0xBCu || op == 0xBDu || op == 0xB8u) {
            out_size = gp_sz; out_is_write = false; return;
        }
        if (op >= 0x90u && op <= 0x9Fu) { out_size = 1u; out_is_write = true; return; }
        if (op == 0xA3u) { out_size = gp_sz; out_is_write = false; return; }
        if (op == 0xABu || op == 0xB3u || op == 0xBBu) { out_size = gp_sz; out_is_write = true; return; }
        if (op == 0xBAu) { out_size = gp_sz; out_is_write = (ex.modrm_reg != 4u); return; }
        if (op == 0xA4u || op == 0xA5u || op == 0xACu || op == 0xADu) { out_size = gp_sz; out_is_write = true; return; }
        if (op == 0xB0u || op == 0xC0u) { out_size = 1u; out_is_write = true; return; }
        if (op == 0xB1u || op == 0xC1u) { out_size = gp_sz; out_is_write = true; return; }
        if (op == 0xC7u && ex.modrm_reg == 1u) {
            out_size = ex.rex_w ? 16u : 8u;
            out_is_write = true;
            return;
        }

        const uint8_t sse_sz = ex.has_f3 ? 4u : (ex.has_f2 ? 8u : 16u);
        if (op == 0x10u) { out_size = sse_sz; out_is_write = false; return; }
        if (op == 0x11u) { out_size = sse_sz; out_is_write = true; return; }
        if (op == 0x28u || op == 0x6Fu) { out_size = 16u; out_is_write = false; return; }
        if (op == 0x29u || op == 0x7Fu) { out_size = 16u; out_is_write = true; return; }
        if (op == 0x2Eu || op == 0x2Fu) { out_size = ex.has_66 ? 8u : 4u; out_is_write = false; return; }
        if (op == 0x6Eu) { out_size = ex.rex_w ? 8u : 4u; out_is_write = false; return; }
        if (op == 0x7Eu) {
            if (ex.has_f3) { out_size = 8u; out_is_write = false; }
            else { out_size = ex.rex_w ? 8u : 4u; out_is_write = true; }
            return;
        }
        if (op == 0xD6u) { out_size = 8u; out_is_write = true; return; }
        if (op >= 0x51u && op <= 0x5Fu) { out_size = sse_sz; out_is_write = false; return; }
        if (op == 0x2Au || op == 0x2Cu || op == 0x2Du || op == 0x5Au || op == 0x5Bu) {
            out_size = (ex.has_f2 || ex.has_66) ? 8u : 4u;
            out_is_write = false;
            return;
        }
        return;
    }

    if (ex.is_vex && ex.map == 1u) {
        const uint8_t vec_sz = (ex.evex_ll == 2u) ? 64u : (ex.vex_l ? 32u : 16u);
        const uint8_t vex_sz = (ex.vex_pp == 2u) ? 4u : ((ex.vex_pp == 3u) ? 8u : vec_sz);
        if (op == 0x28u || op == 0x6Fu || op == 0x5Bu) {
            out_size = vec_sz; out_is_write = false; return;
        }
        if (op == 0x29u || op == 0x7Fu) {
            out_size = vec_sz; out_is_write = true; return;
        }
        if (op == 0x10u || (op >= 0x51u && op <= 0x5Fu)) {
            out_size = vex_sz; out_is_write = false; return;
        }
        if (op == 0x11u) {
            out_size = vex_sz; out_is_write = true; return;
        }
        if (op == 0x2Eu || op == 0x2Fu) { out_size = (ex.vex_pp == 1u) ? 8u : 4u; out_is_write = false; return; }
        if (op == 0x6Eu) { out_size = ex.rex_w ? 8u : 4u; out_is_write = false; return; }
        if (op == 0x7Eu) {
            if (ex.vex_pp == 2u) { out_size = 8u; out_is_write = false; }
            else { out_size = ex.rex_w ? 8u : 4u; out_is_write = true; }
            return;
        }
        if (op == 0xD6u) { out_size = 8u; out_is_write = true; return; }
    }

    if (!ex.is_vex && ex.map == 2u && op == 0xF1u && !ex.has_f2) {
        out_size = gp_sz;
        out_is_write = true;
        return;
    }

    if (ex.map == 3u && op >= 0x14u && op <= 0x17u) {
        out_size = (op == 0x14u) ? 1u : ((op == 0x15u) ? 2u : ((op == 0x16u && ex.rex_w) ? 8u : 4u));
        out_is_write = true;
    }
}

void StepAffineInsn(const DecodedX64Ex& ex,
                    const uint8_t* insn_bytes,
                    uint32_t insn_rva,
                    AffineState& st) noexcept {
    if (ex.base.is_endbr64) return;
    const uint8_t op = ex.op;

    auto kill_gpr = [&st](uint8_t r) noexcept {
        if (r >= BoundedAffineSlicer::kNumGprs) return;
        st.gpr[r] = AffineVal{};
        if (r == 4u) {
            st.rsp_valid = false;
            st.InvalidateAllStack();
        } else if (r == 5u) {
            st.has_rbp_frame = false;
        }
    };

    auto invalidate_stack_if_mem_write = [&]() noexcept {
        if (!ex.is_mem) return;
        uint8_t acc_sz = 0u;
        bool is_write = false;
        ClassifyMemAccess(ex, acc_sz, is_write);
        if (!is_write) return;
        if (!ex.base.has_rip_rel && ex.base.base_reg == 4u) {
            if (!ex.has_index && st.rsp_valid && !(ex.base.is_evex && ex.mod == 1u)) {
                st.InvalidateStackRange(st.rsp_delta + ex.base.disp32, acc_sz);
            } else {
                st.InvalidateAllStack();
            }
        } else if (!ex.base.has_rip_rel && ex.base.base_reg == 5u && st.has_rbp_frame) {
            if (!ex.has_index && !(ex.base.is_evex && ex.mod == 1u)) {
                st.InvalidateStackRange(st.rbp_delta + ex.base.disp32, acc_sz);
            } else {
                st.InvalidateAllStack();
            }
        }
    };

    // Direct / indirect CALL clobbers Win64 volatile registers.
    if (!ex.is_vex && ex.map == 0u &&
        (op == 0xE8u || (op == 0xFFu && (ex.modrm_reg == 2u || ex.modrm_reg == 3u)))) {
        st.ClobberWin64Volatile();
        if (st.rsp_valid) {
            for (size_t i = 0u; i < BoundedAffineSlicer::kNumStackSlots; ++i) {
                if (st.stack[i].used && st.stack[i].frame_off < st.rsp_delta + 0x20LL) {
                    st.stack[i].used = false;
                }
            }
        }
        return;
    }

    if (ex.is_vex) {
        invalidate_stack_if_mem_write();
        if (ex.base.modrm_off != 0u) {
            if (ex.map == 2u) {
                if (op == 0xF3u) {
                    kill_gpr(ex.vex_vvvv);
                } else if (op == 0xF6u) {
                    kill_gpr(ex.reg_field);
                    kill_gpr(ex.vex_vvvv);
                } else if (op == 0xF2u || op == 0xF5u || op == 0xF7u) {
                    kill_gpr(ex.reg_field);
                }
            } else if (ex.map == 3u) {
                if (op == 0xF0u) {
                    kill_gpr(ex.reg_field);
                } else if (op >= 0x14u && op <= 0x17u && !ex.is_mem) {
                    kill_gpr(ex.rm_field);
                }
            } else if (ex.map == 1u) {
                if (op == 0x7Eu && ex.vex_pp == 1u && !ex.is_mem) {
                    kill_gpr(ex.rm_field);
                } else if (op == 0x50u || op == 0xD7u || op == 0x2Cu || op == 0x2Du || op == 0xC5u) {
                    kill_gpr(ex.reg_field);
                }
            }
        }
        return;
    }

    if (ex.map == 0u) {
        // NOP / INT3 / RET / branches
        if ((op == 0x90u && !ex.rex_b) || op == 0xCCu || op == 0xC2u || op == 0xC3u ||
            op == 0xE9u || op == 0xEBu || (op >= 0x70u && op <= 0x7Fu)) {
            return;
        }

        if (op == 0xC8u) {
            kill_gpr(4u);
            kill_gpr(5u);
            return;
        }
        if (op == 0x9Cu) {
            if (st.rsp_valid) {
                st.rsp_delta -= 8;
                st.InvalidateStackRange(st.rsp_delta, 8u);
                st.StoreStack(st.rsp_delta, AffineVal{});
            }
            return;
        }
        if (op == 0x9Du) {
            if (st.rsp_valid) {
                st.rsp_delta += 8;
            }
            return;
        }
        // LEAVE (C9): mov rsp, rbp; pop rbp
        if (op == 0xC9u) {
            if (st.has_rbp_frame) {
                st.rsp_delta = st.rbp_delta + 8;
                st.rsp_valid = true;
            } else {
                st.rsp_valid = false;
                st.InvalidateAllStack();
            }
            st.has_rbp_frame = false;
            st.gpr[5] = AffineVal{};
            return;
        }

        // PUSH reg (50..57)
        if (op >= 0x50u && op <= 0x57u) {
            const uint8_t r = static_cast<uint8_t>((op - 0x50u) | (ex.rex_b ? 8u : 0u));
            if (st.rsp_valid) {
                st.rsp_delta -= 8;
                st.InvalidateStackRange(st.rsp_delta, 8u);
                st.StoreStack(st.rsp_delta, st.gpr[r]);
            }
            return;
        }
        // POP reg (58..5F)
        if (op >= 0x58u && op <= 0x5Fu) {
            const uint8_t r = static_cast<uint8_t>((op - 0x58u) | (ex.rex_b ? 8u : 0u));
            if (r == 4u) {
                kill_gpr(4u);
                return;
            }
            if (st.rsp_valid) {
                st.gpr[r] = st.LoadStack(st.rsp_delta);
                st.rsp_delta += 8;
            } else {
                st.gpr[r] = AffineVal{};
            }
            if (r == 5u) st.has_rbp_frame = false;
            return;
        }
        // PUSH imm (68 / 6A)
        if (op == 0x68u || op == 0x6Au) {
            if (st.rsp_valid) {
                st.rsp_delta -= 8;
                st.InvalidateStackRange(st.rsp_delta, 8u);
                st.StoreStack(st.rsp_delta, AffineVal{});
            }
            return;
        }
        // POP r/m64 (8F /0): invalidate rsp_delta & stack conservatively
        if (op == 0x8Fu) {
            st.rsp_valid = false;
            st.InvalidateAllStack();
            if (!ex.is_mem) {
                kill_gpr(ex.rm_field);
            }
            return;
        }

        // MOV r/m, r (89)
        if (op == 0x89u) {
            if (!ex.is_mem) {
                const uint8_t dst = ex.rm_field;
                const uint8_t src = ex.reg_field;
                if (ex.rex_w) {
                    if (dst == 5u && src == 4u) {
                        st.has_rbp_frame = st.rsp_valid;
                        st.rbp_delta = st.rsp_delta;
                        st.gpr[5] = AffineVal{};
                    } else if (dst == 4u && src == 5u && st.has_rbp_frame) {
                        st.rsp_delta = st.rbp_delta;
                        st.rsp_valid = true;
                        st.gpr[4] = AffineVal{};
                    } else if (dst == 4u) {
                        kill_gpr(4u);
                    } else {
                        st.gpr[dst] = st.gpr[src];
                        if (dst == 5u) st.has_rbp_frame = false;
                    }
                } else {
                    kill_gpr(dst);
                }
            } else if (ex.rex_w && !ex.has_index && !ex.base.has_rip_rel &&
                       ex.base.base_reg == 4u && st.rsp_valid) {
                const int64_t foff = st.rsp_delta + ex.base.disp32;
                st.InvalidateStackRange(foff, 8u);
                st.StoreStack(foff, st.gpr[ex.reg_field]);
            } else if (ex.rex_w && !ex.has_index && !ex.base.has_rip_rel &&
                       ex.base.base_reg == 5u && st.has_rbp_frame) {
                const int64_t foff = st.rbp_delta + ex.base.disp32;
                st.InvalidateStackRange(foff, 8u);
                st.StoreStack(foff, st.gpr[ex.reg_field]);
            } else {
                invalidate_stack_if_mem_write();
            }
            return;
        }

        // MOV r, r/m (8B)
        if (op == 0x8Bu) {
            const uint8_t dst = ex.reg_field;
            if (!ex.is_mem) {
                const uint8_t src = ex.rm_field;
                if (ex.rex_w) {
                    if (dst == 5u && src == 4u) {
                        st.has_rbp_frame = st.rsp_valid;
                        st.rbp_delta = st.rsp_delta;
                        st.gpr[5] = AffineVal{};
                    } else if (dst == 4u && src == 5u && st.has_rbp_frame) {
                        st.rsp_delta = st.rbp_delta;
                        st.rsp_valid = true;
                        st.gpr[4] = AffineVal{};
                    } else if (dst == 4u) {
                        kill_gpr(4u);
                    } else {
                        st.gpr[dst] = st.gpr[src];
                        if (dst == 5u) st.has_rbp_frame = false;
                    }
                } else {
                    kill_gpr(dst);
                }
                return;
            }
            if (dst == 4u || !ex.rex_w) {
                kill_gpr(dst);
                return;
            }
            if (ex.base.has_rip_rel && ex.base.disp_size == 4u) {
                const int64_t tgt = static_cast<int64_t>(insn_rva) + ex.base.len + ex.base.disp32;
                if (tgt >= 0 && tgt <= 0x7FFFFFFFLL) {
                    AffineVal v{};
                    v.kind = AffineBaseKind::Global;
                    v.root_reg = 0xFFu;
                    v.deref_lvl = 1u;
                    v.off[0] = static_cast<int32_t>(tgt);
                    st.gpr[dst] = v;
                } else {
                    st.gpr[dst] = AffineVal{};
                }
            } else if (!ex.has_index && ex.base.base_reg == 4u) {
                st.gpr[dst] = st.rsp_valid ? st.LoadStack(st.rsp_delta + ex.base.disp32) : AffineVal{};
            } else if (!ex.has_index && ex.base.base_reg == 5u && st.has_rbp_frame) {
                st.gpr[dst] = st.LoadStack(st.rbp_delta + ex.base.disp32);
            } else if (!ex.has_index && ex.base.base_reg < BoundedAffineSlicer::kNumGprs &&
                       st.gpr[ex.base.base_reg].kind != AffineBaseKind::Unknown) {
                AffineVal v = st.gpr[ex.base.base_reg];
                int32_t next_off = 0;
                if (v.deref_lvl < 2u && CheckedAddS32(v.off[v.deref_lvl], ex.base.disp32, next_off)) {
                    v.off[v.deref_lvl] = next_off;
                    v.deref_lvl = static_cast<uint8_t>(v.deref_lvl + 1u);
                    v.off[v.deref_lvl] = 0;
                    if (v.kind == AffineBaseKind::ArgReg) v.kind = AffineBaseKind::Deref1;
                    else if (v.kind == AffineBaseKind::Deref1) v.kind = AffineBaseKind::Deref2;
                    st.gpr[dst] = v;
                } else {
                    st.gpr[dst] = AffineVal{};
                }
            } else if (ex.has_index && IsPowerOfTwoSibScale(ex.sib_scale)) {
                AffineVal base_cand{};
                bool found_base = false;
                if (ex.base.base_reg < BoundedAffineSlicer::kNumGprs &&
                    IsStrideEligibleBase(st.gpr[ex.base.base_reg])) {
                    base_cand = st.gpr[ex.base.base_reg];
                    found_base = true;
                } else if (ex.sib_scale == 1u &&
                           ex.sib_index_reg < BoundedAffineSlicer::kNumGprs &&
                           IsStrideEligibleBase(st.gpr[ex.sib_index_reg])) {
                    base_cand = st.gpr[ex.sib_index_reg];
                    found_base = true;
                }
                int32_t next_off = 0;
                if (found_base && base_cand.deref_lvl < 2u &&
                    CheckedAddS32(base_cand.off[base_cand.deref_lvl], ex.base.disp32, next_off)) {
                    base_cand.off[base_cand.deref_lvl] = next_off;
                    base_cand.deref_lvl = static_cast<uint8_t>(base_cand.deref_lvl + 1u);
                    base_cand.off[base_cand.deref_lvl] = 0;
                    if (base_cand.kind == AffineBaseKind::ArgReg) base_cand.kind = AffineBaseKind::Deref1;
                    else if (base_cand.kind == AffineBaseKind::Deref1) base_cand.kind = AffineBaseKind::Deref2;
                    base_cand.stride = ex.sib_scale;
                    st.gpr[dst] = base_cand;
                } else {
                    st.gpr[dst] = AffineVal{};
                }
            } else {
                st.gpr[dst] = AffineVal{};
            }
            if (dst == 5u) st.has_rbp_frame = false;
            return;
        }

        // LEA r, [mem] (8D)
        if (op == 0x8Du && ex.is_mem) {
            const uint8_t dst = ex.reg_field;
            if (dst == 4u) {
                if (ex.rex_w && !ex.has_index && !ex.base.has_rip_rel &&
                    ex.base.base_reg == 4u && st.rsp_valid) {
                    st.rsp_delta += ex.base.disp32;
                } else if (ex.rex_w && !ex.has_index && !ex.base.has_rip_rel &&
                           ex.base.base_reg == 5u && st.has_rbp_frame) {
                    st.rsp_delta = st.rbp_delta + ex.base.disp32;
                    st.rsp_valid = true;
                } else {
                    st.rsp_valid = false;
                    st.InvalidateAllStack();
                }
                st.gpr[4] = AffineVal{};
                return;
            }
            if (dst == 5u && ex.rex_w && !ex.has_index && !ex.base.has_rip_rel &&
                ex.base.base_reg == 4u && st.rsp_valid) {
                st.has_rbp_frame = true;
                st.rbp_delta = st.rsp_delta + ex.base.disp32;
                st.gpr[5] = AffineVal{};
                return;
            }
            if (ex.rex_w && ex.base.has_rip_rel && ex.base.disp_size == 4u) {
                const int64_t tgt = static_cast<int64_t>(insn_rva) + ex.base.len + ex.base.disp32;
                if (tgt >= 0 && tgt <= 0x7FFFFFFFLL) {
                    AffineVal v{};
                    v.kind = AffineBaseKind::Global;
                    v.root_reg = 0xFFu;
                    v.deref_lvl = 0u;
                    v.off[0] = static_cast<int32_t>(tgt);
                    st.gpr[dst] = v;
                } else {
                    st.gpr[dst] = AffineVal{};
                }
            } else if (ex.rex_w && !ex.has_index && !ex.base.has_rip_rel &&
                       ex.base.base_reg < BoundedAffineSlicer::kNumGprs &&
                       st.gpr[ex.base.base_reg].kind != AffineBaseKind::Unknown) {
                AffineVal v = st.gpr[ex.base.base_reg];
                int32_t next_off = 0;
                if (v.deref_lvl < 3u && CheckedAddS32(v.off[v.deref_lvl], ex.base.disp32, next_off)) {
                    v.off[v.deref_lvl] = next_off;
                    st.gpr[dst] = v;
                } else {
                    st.gpr[dst] = AffineVal{};
                }
            } else if (ex.rex_w && ex.has_index && !ex.base.has_rip_rel &&
                       IsPowerOfTwoSibScale(ex.sib_scale)) {
                AffineVal base_cand{};
                bool found_base = false;
                if (ex.base.base_reg < BoundedAffineSlicer::kNumGprs &&
                    IsStrideEligibleBase(st.gpr[ex.base.base_reg])) {
                    base_cand = st.gpr[ex.base.base_reg];
                    found_base = true;
                } else if (ex.sib_scale == 1u &&
                           ex.sib_index_reg < BoundedAffineSlicer::kNumGprs &&
                           IsStrideEligibleBase(st.gpr[ex.sib_index_reg])) {
                    base_cand = st.gpr[ex.sib_index_reg];
                    found_base = true;
                }
                int32_t next_off = 0;
                if (found_base && base_cand.deref_lvl < 3u &&
                    CheckedAddS32(base_cand.off[base_cand.deref_lvl], ex.base.disp32, next_off)) {
                    base_cand.off[base_cand.deref_lvl] = next_off;
                    base_cand.stride = ex.sib_scale;
                    st.gpr[dst] = base_cand;
                } else {
                    st.gpr[dst] = AffineVal{};
                }
            } else {
                st.gpr[dst] = AffineVal{};
            }
            if (dst == 5u) st.has_rbp_frame = false;
            return;
        }

        // ADD / SUB / AND / OR / XOR / CMP imm (81 / 83)
        if (op == 0x81u || op == 0x83u) {
            if (ex.modrm_reg == 7u) return; // CMP
            if (ex.is_mem) {
                invalidate_stack_if_mem_write();
                return;
            }
            const uint8_t dst = ex.rm_field;
            if ((ex.modrm_reg == 0u || ex.modrm_reg == 5u) && ex.rex_w) {
                int64_t imm = 0;
                if (op == 0x83u && ex.base.imm_size == 1u) {
                    imm = static_cast<int8_t>(insn_bytes[ex.base.imm_off]);
                } else if (op == 0x81u && ex.base.imm_size == 4u) {
                    imm = sig_x64::ReadS32(insn_bytes + ex.base.imm_off);
                } else {
                    kill_gpr(dst);
                    return;
                }
                const int64_t delta = (ex.modrm_reg == 5u) ? -imm : imm;
                if (dst == 4u) {
                    if (st.rsp_valid) st.rsp_delta += delta;
                } else if (st.gpr[dst].kind != AffineBaseKind::Unknown &&
                           delta >= std::numeric_limits<int32_t>::min() &&
                           delta <= std::numeric_limits<int32_t>::max()) {
                    int32_t next_off = 0;
                    if (CheckedAddS32(st.gpr[dst].off[st.gpr[dst].deref_lvl],
                                      static_cast<int32_t>(delta), next_off)) {
                        st.gpr[dst].off[st.gpr[dst].deref_lvl] = next_off;
                    } else {
                        st.gpr[dst] = AffineVal{};
                    }
                } else {
                    st.gpr[dst] = AffineVal{};
                }
                if (dst == 5u) st.has_rbp_frame = false;
            } else {
                // Covers AND rsp, imm (stack alignment) and all non-affine ALU imm ops.
                kill_gpr(dst);
            }
            return;
        }

        // ADD/SUB RAX, imm32 (05 / 2D)
        if ((op == 0x05u || op == 0x2Du) && ex.base.imm_size == 4u) {
            if (ex.rex_w && st.gpr[0].kind != AffineBaseKind::Unknown) {
                const int64_t imm = sig_x64::ReadS32(insn_bytes + ex.base.imm_off);
                const int64_t delta = (op == 0x2Du) ? -imm : imm;
                int32_t next_off = 0;
                if (delta >= std::numeric_limits<int32_t>::min() &&
                    delta <= std::numeric_limits<int32_t>::max() &&
                    CheckedAddS32(st.gpr[0].off[st.gpr[0].deref_lvl],
                                  static_cast<int32_t>(delta), next_off)) {
                    st.gpr[0].off[st.gpr[0].deref_lvl] = next_off;
                } else {
                    st.gpr[0] = AffineVal{};
                }
            } else {
                st.gpr[0] = AffineVal{};
            }
            return;
        }

        // Flags-only CMP / TEST
        if ((op >= 0x38u && op <= 0x3Du) || op == 0x84u || op == 0x85u ||
            op == 0xA8u || op == 0xA9u ||
            (op == 0x80u && ex.modrm_reg == 7u) ||
            ((op == 0xF6u || op == 0xF7u) && ex.modrm_reg <= 1u)) {
            return;
        }

        // MOV imm -> reg (B0..BF)
        if (op >= 0xB0u && op <= 0xBFu) {
            const uint8_t raw_dst = static_cast<uint8_t>(
                ((op >= 0xB8u) ? (op - 0xB8u) : (op - 0xB0u)) | (ex.rex_b ? 8u : 0u));
            const uint8_t dst = (op <= 0xB7u) ? NormalizeGpr8(raw_dst, ex.has_rex) : raw_dst;
            kill_gpr(dst);
            return;
        }

        // Conservative kill for remaining map-0 GPR / stack writers
        if (op == 0x8Au) {
            kill_gpr(NormalizeGpr8(ex.reg_field, ex.has_rex));
            return;
        }
        if (op == 0x63u || op == 0x69u || op == 0x6Bu) {
            kill_gpr(ex.reg_field);
            return;
        }
        if (op == 0x88u || op == 0xC6u || op == 0x80u || op == 0xC0u ||
            op == 0xD0u || op == 0xD2u || op == 0xFEu) {
            if (ex.is_mem) {
                invalidate_stack_if_mem_write();
            } else {
                kill_gpr(NormalizeGpr8(ex.rm_field, ex.has_rex));
            }
            return;
        }
        if (op == 0xC7u || op == 0xC1u || op == 0xD1u || op == 0xD3u) {
            if (ex.is_mem) {
                invalidate_stack_if_mem_write();
            } else {
                kill_gpr(ex.rm_field);
            }
            return;
        }
        if (op == 0xFFu) {
            if (ex.modrm_reg <= 1u) {
                if (ex.is_mem) {
                    invalidate_stack_if_mem_write();
                } else {
                    const uint8_t dst = ex.rm_field;
                    if (dst == 4u) {
                        kill_gpr(4u);
                    } else if (ex.rex_w && st.gpr[dst].kind != AffineBaseKind::Unknown) {
                        const int32_t d = (ex.modrm_reg == 0u) ? 1 : -1;
                        int32_t next_off = 0;
                        if (CheckedAddS32(st.gpr[dst].off[st.gpr[dst].deref_lvl], d, next_off)) {
                            st.gpr[dst].off[st.gpr[dst].deref_lvl] = next_off;
                        } else {
                            st.gpr[dst] = AffineVal{};
                        }
                    } else {
                        st.gpr[dst] = AffineVal{};
                    }
                    if (dst == 5u) st.has_rbp_frame = false;
                }
            } else if (ex.modrm_reg == 6u) {
                if (st.rsp_valid) {
                    st.rsp_delta -= 8;
                    st.InvalidateStackRange(st.rsp_delta, 8u);
                    st.StoreStack(st.rsp_delta, AffineVal{});
                }
            }
            return;
        }
        if (op < 0x38u) {
            const uint8_t low = static_cast<uint8_t>(op & 7u);
            if (low == 0u || low == 1u) {
                if (ex.is_mem) {
                    invalidate_stack_if_mem_write();
                } else {
                    const uint8_t dst = (low == 0u) ? NormalizeGpr8(ex.rm_field, ex.has_rex) : ex.rm_field;
                    kill_gpr(dst);
                }
            } else if (low == 2u || low == 3u) {
                const uint8_t dst = (low == 2u) ? NormalizeGpr8(ex.reg_field, ex.has_rex) : ex.reg_field;
                kill_gpr(dst);
            } else if (low == 4u || low == 5u) {
                st.gpr[0] = AffineVal{};
            }
            return;
        }
        if (op == 0x86u || op == 0x87u) {
            if (ex.is_mem) {
                invalidate_stack_if_mem_write();
                const uint8_t r = (op == 0x86u) ? NormalizeGpr8(ex.reg_field, ex.has_rex) : ex.reg_field;
                kill_gpr(r);
            } else if (ex.rex_w && op == 0x87u && ex.reg_field != 4u && ex.rm_field != 4u) {
                std::swap(st.gpr[ex.reg_field], st.gpr[ex.rm_field]);
                if (ex.reg_field == 5u || ex.rm_field == 5u) st.has_rbp_frame = false;
            } else {
                const uint8_t r1 = (op == 0x86u) ? NormalizeGpr8(ex.reg_field, ex.has_rex) : ex.reg_field;
                const uint8_t r2 = (op == 0x86u) ? NormalizeGpr8(ex.rm_field, ex.has_rex) : ex.rm_field;
                kill_gpr(r1);
                kill_gpr(r2);
            }
            return;
        }
        if (op >= 0x90u && op <= 0x97u) {
            const uint8_t r = static_cast<uint8_t>((op - 0x90u) | (ex.rex_b ? 8u : 0u));
            kill_gpr(0u);
            kill_gpr(r);
            return;
        }
        if (op == 0x98u) { st.gpr[0] = AffineVal{}; return; }
        if (op == 0x99u) { st.gpr[2] = AffineVal{}; return; }
        if (op == 0xF6u || op == 0xF7u) {
            if (ex.modrm_reg <= 3u) {
                if (ex.is_mem) {
                    invalidate_stack_if_mem_write();
                } else {
                    const uint8_t dst = (op == 0xF6u) ? NormalizeGpr8(ex.rm_field, ex.has_rex) : ex.rm_field;
                    kill_gpr(dst);
                }
            } else {
                st.gpr[0] = AffineVal{};
                st.gpr[2] = AffineVal{};
            }
            return;
        }
        if (op == 0xA0u || op == 0xA1u) {
            kill_gpr(0u);
            return;
        }
        if (op >= 0xA4u && op <= 0xAFu) {
            if (ex.has_f2 || ex.has_f3) kill_gpr(1u);
            if (op == 0xA4u || op == 0xA5u) {
                st.InvalidateAllStack();
                kill_gpr(6u);
                kill_gpr(7u);
            } else if (op == 0xA6u || op == 0xA7u) {
                kill_gpr(6u);
                kill_gpr(7u);
            } else if (op == 0xAAu || op == 0xABu) {
                st.InvalidateAllStack();
                kill_gpr(7u);
            } else if (op == 0xACu || op == 0xADu) {
                kill_gpr(0u);
                kill_gpr(6u);
            } else if (op == 0xAEu || op == 0xAFu) {
                kill_gpr(7u);
            }
            return;
        }
        invalidate_stack_if_mem_write();
        return;
    }

    if (ex.map == 1u) {
        if (op == 0x1Fu || (op >= 0x80u && op <= 0x8Fu)) return;
        invalidate_stack_if_mem_write();
        if (op == 0x31u) {
            kill_gpr(0u);
            kill_gpr(2u);
            return;
        }
        if (op == 0x01u && ex.base.modrm_off != 0u && insn_bytes[ex.base.modrm_off] == 0xF9u) {
            kill_gpr(0u);
            kill_gpr(1u);
            kill_gpr(2u);
            return;
        }
        if (op == 0xA2u) {
            kill_gpr(0u);
            kill_gpr(1u);
            kill_gpr(2u);
            kill_gpr(3u);
            return;
        }
        if ((op >= 0x40u && op <= 0x4Fu) || op == 0xAFu || op == 0xB6u || op == 0xB7u ||
            op == 0xB8u || op == 0xBCu || op == 0xBDu || op == 0xBEu || op == 0xBFu ||
            op == 0x2Cu || op == 0x2Du || op == 0x50u || op == 0xD7u || op == 0xC5u) {
            kill_gpr(ex.reg_field);
            return;
        }
        if (op == 0xABu || op == 0xB3u || op == 0xBBu ||
            (op == 0xBAu && ex.modrm_reg >= 5u && ex.modrm_reg <= 7u)) {
            if (!ex.is_mem) kill_gpr(ex.rm_field);
            return;
        }
        if (op >= 0x90u && op <= 0x9Fu) {
            if (!ex.is_mem) kill_gpr(NormalizeGpr8(ex.rm_field, ex.has_rex));
            return;
        }
        if (op == 0xA4u || op == 0xA5u || op == 0xACu || op == 0xADu) {
            if (!ex.is_mem) kill_gpr(ex.rm_field);
            return;
        }
        if (op == 0xC7u) {
            if (ex.is_mem && ex.modrm_reg == 1u) {
                kill_gpr(0u);
                kill_gpr(2u);
            } else if (!ex.is_mem && (ex.modrm_reg == 6u || ex.modrm_reg == 7u)) {
                kill_gpr(ex.rm_field);
            }
            return;
        }
        if (op == 0x7Eu && !ex.has_f3 && !ex.is_mem) {
            kill_gpr(ex.rm_field);
            return;
        }
        if (op >= 0xC8u && op <= 0xCFu) {
            const uint8_t r = static_cast<uint8_t>((op - 0xC8u) | (ex.rex_b ? 8u : 0u));
            kill_gpr(r);
            return;
        }
        if (op == 0xB0u || op == 0xB1u) {
            st.gpr[0] = AffineVal{};
            if (!ex.is_mem) {
                const uint8_t dst = (op == 0xB0u) ? NormalizeGpr8(ex.rm_field, ex.has_rex) : ex.rm_field;
                kill_gpr(dst);
            }
            return;
        }
        if (op == 0xC0u || op == 0xC1u) {
            const uint8_t r1 = (op == 0xC0u) ? NormalizeGpr8(ex.reg_field, ex.has_rex) : ex.reg_field;
            kill_gpr(r1);
            if (!ex.is_mem) {
                const uint8_t r2 = (op == 0xC0u) ? NormalizeGpr8(ex.rm_field, ex.has_rex) : ex.rm_field;
                kill_gpr(r2);
            }
            return;
        }
        return;
    }

    if (ex.map == 2u) {
        invalidate_stack_if_mem_write();
        if (op == 0xF0u || (op == 0xF1u && ex.has_f2) || op == 0xF6u) {
            kill_gpr(ex.reg_field);
        }
        return;
    }

    if (ex.map == 3u) {
        invalidate_stack_if_mem_write();
        if (op >= 0x14u && op <= 0x17u && !ex.is_mem) {
            kill_gpr(ex.rm_field);
        }
        return;
    }

    invalidate_stack_if_mem_write();
}

// Hardened JSON DOM for OverrideTable (depth <= 8, keys <= 512, <= 256 KB).
struct JsonVal {
    enum class Kind : uint8_t { Null, Bool, Int, Str, Arr, Obj };
    Kind kind = Kind::Null;
    bool bval = false;
    uint64_t uval = 0u;
    bool is_neg = false;
    bool is_float = false;
    std::string sval;
    std::vector<JsonVal> arr;
    std::vector<std::pair<std::string, JsonVal>> obj;

    const JsonVal* Find(const char* key) const noexcept {
        if (kind != Kind::Obj || !key) return nullptr;
        for (const auto& kv : obj) {
            if (kv.first == key) return &kv.second;
        }
        return nullptr;
    }
};

class HardenedJsonParser {
public:
    static constexpr uint32_t kMaxDepth = 8u;
    static constexpr uint32_t kMaxKeys  = 512u;
    static constexpr uint32_t kMaxNodes = 4096u;

    HardenedJsonParser(const char* data, size_t len) noexcept
        : data_(data), len_(len), pos_(0u), key_count_(0u), node_count_(0u) {
        if (len_ >= 3u &&
            static_cast<uint8_t>(data_[0]) == 0xEFu &&
            static_cast<uint8_t>(data_[1]) == 0xBBu &&
            static_cast<uint8_t>(data_[2]) == 0xBFu) {
            pos_ = 3u;
        }
    }

    bool ParseRootObject(JsonVal& out) {
        SkipWs();
        if (pos_ >= len_ || data_[pos_] != '{') return false;
        if (++node_count_ > kMaxNodes) return false;
        if (!ParseObject(out, 1u)) return false;
        SkipWs();
        return pos_ == len_;
    }

private:
    void SkipWs() noexcept {
        while (pos_ < len_) {
            const char c = data_[pos_];
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                ++pos_;
            } else {
                break;
            }
        }
    }

    bool ParseValue(JsonVal& out, uint32_t depth) {
        if (depth > kMaxDepth) return false;
        if (++node_count_ > kMaxNodes) return false;
        SkipWs();
        if (pos_ >= len_) return false;
        const char c = data_[pos_];
        if (c == '{') return ParseObject(out, depth);
        if (c == '[') return ParseArray(out, depth);
        if (c == '"') {
            out = JsonVal{};
            out.kind = JsonVal::Kind::Str;
            return ParseString(out.sval);
        }
        if (c == 't') {
            if (pos_ + 4u <= len_ && std::memcmp(data_ + pos_, "true", 4u) == 0) {
                pos_ += 4u;
                out = JsonVal{};
                out.kind = JsonVal::Kind::Bool;
                out.bval = true;
                return true;
            }
            return false;
        }
        if (c == 'f') {
            if (pos_ + 5u <= len_ && std::memcmp(data_ + pos_, "false", 5u) == 0) {
                pos_ += 5u;
                out = JsonVal{};
                out.kind = JsonVal::Kind::Bool;
                out.bval = false;
                return true;
            }
            return false;
        }
        if (c == 'n') {
            if (pos_ + 4u <= len_ && std::memcmp(data_ + pos_, "null", 4u) == 0) {
                pos_ += 4u;
                out = JsonVal{};
                out.kind = JsonVal::Kind::Null;
                return true;
            }
            return false;
        }
        if (c == '-' || (c >= '0' && c <= '9')) {
            return ParseNumber(out);
        }
        return false;
    }

    bool ParseObject(JsonVal& out, uint32_t depth) {
        if (depth > kMaxDepth) return false;
        if (pos_ >= len_ || data_[pos_] != '{') return false;
        ++pos_;
        out = JsonVal{};
        out.kind = JsonVal::Kind::Obj;
        SkipWs();
        if (pos_ < len_ && data_[pos_] == '}') {
            ++pos_;
            return true;
        }
        for (;;) {
            SkipWs();
            if (pos_ >= len_ || data_[pos_] != '"') return false;
            std::string key;
            if (!ParseString(key)) return false;
            ++key_count_;
            if (key_count_ > kMaxKeys) return false;

            SkipWs();
            if (pos_ >= len_ || data_[pos_] != ':') return false;
            ++pos_;

            JsonVal val;
            if (!ParseValue(val, depth + 1u)) return false;
            for (const auto& existing : out.obj) {
                if (existing.first == key) return false; // Reject duplicate JSON object keys
            }
            out.obj.emplace_back(std::move(key), std::move(val));

            SkipWs();
            if (pos_ >= len_) return false;
            if (data_[pos_] == '}') {
                ++pos_;
                return true;
            }
            if (data_[pos_] != ',') return false;
            ++pos_;
        }
    }

    bool ParseArray(JsonVal& out, uint32_t depth) {
        if (depth > kMaxDepth) return false;
        if (pos_ >= len_ || data_[pos_] != '[') return false;
        ++pos_;
        out = JsonVal{};
        out.kind = JsonVal::Kind::Arr;
        SkipWs();
        if (pos_ < len_ && data_[pos_] == ']') {
            ++pos_;
            return true;
        }
        for (;;) {
            if (out.arr.size() >= 1024u) return false;
            JsonVal elem;
            if (!ParseValue(elem, depth + 1u)) return false;
            out.arr.push_back(std::move(elem));

            SkipWs();
            if (pos_ >= len_) return false;
            if (data_[pos_] == ']') {
                ++pos_;
                return true;
            }
            if (data_[pos_] != ',') return false;
            ++pos_;
        }
    }

    bool ParseString(std::string& out) {
        out.clear();
        if (pos_ >= len_ || data_[pos_] != '"') return false;
        ++pos_;
        while (pos_ < len_) {
            const unsigned char ch = static_cast<unsigned char>(data_[pos_++]);
            if (ch == '"') return true;
            if (ch < 0x20u) return false;
            if (ch != '\\') {
                out.push_back(static_cast<char>(ch));
                continue;
            }
            if (pos_ >= len_) return false;
            const char esc = data_[pos_++];
            switch (esc) {
                case '"':  out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case '/':  out.push_back('/'); break;
                case 'b':  out.push_back('\b'); break;
                case 'f':  out.push_back('\f'); break;
                case 'n':  out.push_back('\n'); break;
                case 'r':  out.push_back('\r'); break;
                case 't':  out.push_back('\t'); break;
                case 'u': {
                    auto read_hex4 = [&](uint32_t& out_u16) noexcept -> bool {
                        if (pos_ + 4u > len_) return false;
                        uint32_t v = 0u;
                        for (int k = 0; k < 4; ++k) {
                            const int nib = HexCharToNibble(data_[pos_++]);
                            if (nib < 0) return false;
                            v = (v << 4) | static_cast<uint32_t>(nib);
                        }
                        out_u16 = v;
                        return true;
                    };
                    uint32_t cp = 0u;
                    if (!read_hex4(cp)) return false;
                    if (cp >= 0xD800u && cp <= 0xDBFFu) {
                        if (pos_ + 6u > len_ || data_[pos_] != '\\' || data_[pos_ + 1u] != 'u') {
                            return false;
                        }
                        pos_ += 2u;
                        uint32_t lo = 0u;
                        if (!read_hex4(lo) || lo < 0xDC00u || lo > 0xDFFFu) return false;
                        cp = 0x10000u + (((cp - 0xD800u) << 10) | (lo - 0xDC00u));
                    } else if (cp >= 0xDC00u && cp <= 0xDFFFu) {
                        return false;
                    }
                    if (cp == 0u) return false;
                    if (cp < 0x80u) {
                        out.push_back(static_cast<char>(cp));
                    } else if (cp < 0x800u) {
                        out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
                        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
                    } else if (cp < 0x10000u) {
                        out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
                        out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
                        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
                    } else {
                        out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
                        out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
                        out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
                        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
                    }
                    break;
                }
                default:
                    return false;
            }
        }
        return false;
    }

    bool ParseNumber(JsonVal& out) {
        out = JsonVal{};
        out.kind = JsonVal::Kind::Int;
        if (pos_ < len_ && data_[pos_] == '-') {
            out.is_neg = true;
            ++pos_;
        }
        if (pos_ >= len_ || data_[pos_] < '0' || data_[pos_] > '9') return false;
        uint64_t v = 0u;
        if (data_[pos_] == '0') {
            ++pos_;
            if (pos_ < len_ && data_[pos_] >= '0' && data_[pos_] <= '9') return false;
        } else {
            while (pos_ < len_ && data_[pos_] >= '0' && data_[pos_] <= '9') {
                const uint64_t d = static_cast<uint64_t>(data_[pos_++] - '0');
                if (v > (std::numeric_limits<uint64_t>::max() - d) / 10u) return false;
                v = v * 10u + d;
            }
        }
        // Accept fractional/exponent numbers in metadata fields (e.g. confidence: 0.99)
        if (pos_ < len_ && data_[pos_] == '.') {
            out.is_float = true;
            ++pos_;
            if (pos_ >= len_ || data_[pos_] < '0' || data_[pos_] > '9') return false;
            while (pos_ < len_ && data_[pos_] >= '0' && data_[pos_] <= '9') ++pos_;
        }
        if (pos_ < len_ && (data_[pos_] == 'e' || data_[pos_] == 'E')) {
            out.is_float = true;
            ++pos_;
            if (pos_ < len_ && (data_[pos_] == '+' || data_[pos_] == '-')) ++pos_;
            if (pos_ >= len_ || data_[pos_] < '0' || data_[pos_] > '9') return false;
            while (pos_ < len_ && data_[pos_] >= '0' && data_[pos_] <= '9') ++pos_;
        }
        out.uval = v;
        return true;
    }

    const char* data_;
    size_t      len_;
    size_t      pos_;
    uint32_t    key_count_;
    uint32_t    node_count_;
};

bool ParseJsonU32(const JsonVal& jv, uint32_t& out) noexcept {
    if (jv.kind == JsonVal::Kind::Int) {
        if (jv.is_neg || jv.is_float || jv.uval > 0xFFFFFFFFULL) return false;
        out = static_cast<uint32_t>(jv.uval);
        return true;
    }
    if (jv.kind == JsonVal::Kind::Str) {
        const std::string& s = jv.sval;
        if (s.empty()) return false;
        size_t i = 0u;
        uint32_t base = 10u;
        if (s.size() > 2u && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
            base = 16u;
            i = 2u;
        }
        if (i >= s.size()) return false;
        uint64_t val = 0u;
        for (; i < s.size(); ++i) {
            const int d = (base == 16u) ? HexCharToNibble(s[i])
                                        : ((s[i] >= '0' && s[i] <= '9') ? (s[i] - '0') : -1);
            if (d < 0) return false;
            val = val * base + static_cast<uint64_t>(d);
            if (val > 0xFFFFFFFFULL) return false;
        }
        out = static_cast<uint32_t>(val);
        return true;
    }
    return false;
}

bool ParseHexByteString(const std::string& s, uint8_t out_bytes[16], uint8_t& out_len) noexcept {
    out_len = 0u;
    size_t i = 0u;
    while (i < s.size()) {
        while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == ',' || s[i] == '-')) ++i;
        if (i >= s.size()) break;
        if (i + 1u < s.size() && s[i] == '0' && (s[i + 1u] == 'x' || s[i + 1u] == 'X')) {
            i += 2u;
        }
        if (i + 1u >= s.size()) return false;
        const int hi = HexCharToNibble(s[i]);
        const int lo = HexCharToNibble(s[i + 1u]);
        if (hi < 0 || lo < 0) return false;
        if (out_len >= 16u) return false;
        out_bytes[out_len++] = static_cast<uint8_t>((hi << 4) | lo);
        i += 2u;
    }
    return out_len >= 1u;
}

#pragma pack(push, 1)
struct CacheHeaderV4 {
    uint32_t magic;
    uint32_t version;
    uint32_t crc32;
    uint32_t pe_timestamp;
    uint32_t pe_size_of_image;
    uint32_t pe_checksum;
    uint8_t  header_sha256[32];
    uint64_t table_hash;
    uint32_t rva_count;
    uint32_t off_count;
    uint32_t extra_bytes;
    uint32_t anchor_count;
};

struct CacheAnchorDisk {
    uint32_t rva;
    uint8_t  len;
    uint8_t  pad[3];
    uint8_t  bytes[16];
};
#pragma pack(pop)

void BuildCacheFilePathV4(const wchar_t* cache_dir,
                          const wchar_t* file_prefix,
                          const PeFingerprint& fp,
                          wchar_t* out_path,
                          size_t out_chars) noexcept {
    const size_t dir_len = std::wcslen(cache_dir);
    const wchar_t* sep = (dir_len > 0u && (cache_dir[dir_len - 1u] == L'\\' || cache_dir[dir_len - 1u] == L'/'))
                             ? L""
                             : L"\\";
    const wchar_t* pfx = (file_prefix && file_prefix[0]) ? file_prefix : L"sigs";
    uint64_t sha_hi = 0ULL;
    for (int i = 0; i < 8; ++i) {
        sha_hi = (sha_hi << 8) | fp.header_sha256.bytes[i];
    }
    _snwprintf_s(out_path, out_chars, _TRUNCATE, L"%s%s%s_v4_%08X_%016llX.cache",
                 cache_dir, sep, pfx, fp.size_of_image,
                 static_cast<unsigned long long>(sha_hi));
}

bool IsRvaInRealSection(const PeView& pe, uint32_t rva, size_t len) noexcept {
    if (!pe.valid || len == 0u) return false;
    if (!pe.all_sections.empty()) {
        for (const auto& sec : pe.all_sections) {
            if (sec.ContainsRva(rva, len)) return true;
        }
        return pe.pdata.ContainsRva(rva, len);
    }
    return pe.text.ContainsRva(rva, len) ||
           pe.rdata.ContainsRva(rva, len) ||
           pe.data.ContainsRva(rva, len) ||
           pe.pdata.ContainsRva(rva, len);
}

bool IsValidSymbolOverrideSectionRva(const PeView& pe, uint32_t rva) noexcept {
    if (!pe.valid || rva == 0u || rva >= pe.size_of_image) return false;
    auto is_code_or_data_sec = [](const PeSection& sec) noexcept -> bool {
        if (std::strcmp(sec.name, ".rsrc") == 0 ||
            std::strcmp(sec.name, ".reloc") == 0 ||
            std::strcmp(sec.name, ".pdata") == 0) {
            return false;
        }
        if ((sec.characteristics & IMAGE_SCN_MEM_DISCARDABLE) != 0u) {
            return false;
        }
        return (sec.characteristics & (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE)) != 0u;
    };
    if (!pe.all_sections.empty()) {
        for (const auto& sec : pe.all_sections) {
            if (sec.ContainsRva(rva, 1u) && is_code_or_data_sec(sec)) {
                return true;
            }
        }
        return false;
    }
    return pe.text.ContainsRva(rva, 1u) ||
           pe.rdata.ContainsRva(rva, 1u) ||
           pe.data.ContainsRva(rva, 1u);
}

bool ResolveVtableSiblingFromHits(const PeView& pe,
                                  uint32_t anchor_fn_rva,
                                  uint32_t ref_wrapper_fn_rva,
                                  int32_t  rel_slot,
                                  const std::vector<uint32_t>& anchor_hits,
                                  uint32_t& out_target_rva,
                                  uint32_t* out_vtbl_slot_rva) {
    out_target_rva = 0u;
    if (out_vtbl_slot_rva) *out_vtbl_slot_rva = 0u;
    if (anchor_hits.empty()) return false;

    auto read_vtable_fn = [&pe](int64_t slot_rva_s64, uint32_t& out_fn) noexcept -> bool {
        if (slot_rva_s64 < 0 || slot_rva_s64 > 0xFFFFFFFFLL) return false;
        const uint32_t srva = static_cast<uint32_t>(slot_rva_s64);
        if (!pe.IsRdataRva(srva, 8u)) return false;
        uint32_t fn_rva = 0u;
        if (!pe.ReadPtrRva(srva, fn_rva)) return false;
        if (!pe.IsExecRva(fn_rva)) return false;
        // Reject mid-function pointers, while allowing Win64 ABI leaf functions / MSVC this-adjustor thunks
        // which legitimately have no .pdata RUNTIME_FUNCTION entry.
        uint32_t fn_b = 0u, fn_e = 0u;
        if (pe.LookupFunction(fn_rva, fn_b, fn_e) && fn_b != fn_rva) return false;
        out_fn = fn_rva;
        return true;
    };

    bool found_any = false;
    uint32_t agreed_target = 0u;
    uint32_t agreed_slot = 0u;

    std::vector<uint32_t> base_slots;
    for (uint32_t anchor_slot : anchor_hits) {
        base_slots.clear();
        if (ref_wrapper_fn_rva == 0u) {
            base_slots.push_back(anchor_slot);
        } else if (anchor_fn_rva == ref_wrapper_fn_rva) {
            base_slots.push_back(anchor_slot);
        } else {
            // Scan contiguous .text-pointer vtable slots in [-32, +32] around anchor_slot
            // and pick ONLY the unique nearest ref_wrapper_fn_rva (smallest |d|).
            // Fail closed on equal-distance (-dist, +dist) tie.
            int32_t best_dist = 33;
            uint32_t best_slot = 0u;
            bool neg_ok = true;
            bool pos_ok = true;
            for (int32_t dist = 1; dist <= 32 && (neg_ok || pos_ok); ++dist) {
                bool hit_neg = false;
                uint32_t neg_slot = 0u;
                if (neg_ok) {
                    uint32_t fn_rva = 0u;
                    const int64_t s = static_cast<int64_t>(anchor_slot) - static_cast<int64_t>(dist) * 8LL;
                    if (!read_vtable_fn(s, fn_rva)) {
                        neg_ok = false;
                    } else if (fn_rva == ref_wrapper_fn_rva) {
                        hit_neg = true;
                        neg_slot = static_cast<uint32_t>(s);
                    }
                }
                bool hit_pos = false;
                uint32_t pos_slot = 0u;
                if (pos_ok) {
                    uint32_t fn_rva = 0u;
                    const int64_t s = static_cast<int64_t>(anchor_slot) + static_cast<int64_t>(dist) * 8LL;
                    if (!read_vtable_fn(s, fn_rva)) {
                        pos_ok = false;
                    } else if (fn_rva == ref_wrapper_fn_rva) {
                        hit_pos = true;
                        pos_slot = static_cast<uint32_t>(s);
                    }
                }
                if (hit_neg && hit_pos) {
                    return false; // Fail-Closed on equal-distance (-dist, +dist) tie
                }
                if (hit_neg) {
                    best_dist = dist;
                    best_slot = neg_slot;
                    break;
                }
                if (hit_pos) {
                    best_dist = dist;
                    best_slot = pos_slot;
                    break;
                }
            }
            if (best_dist <= 32 && best_slot != 0u) {
                base_slots.push_back(best_slot);
            }
        }

        for (uint32_t base_slot : base_slots) {
            // Verify every intermediate slot up to rel_slot stays within contiguous valid vtable.
            const int32_t step = (rel_slot >= 0) ? 1 : -1;
            const int32_t steps = (rel_slot >= 0) ? rel_slot : -rel_slot;
            uint32_t tgt_fn = 0u;
            int64_t cur_slot = static_cast<int64_t>(base_slot);
            if (steps == 0) {
                if (!read_vtable_fn(cur_slot, tgt_fn)) return false;
            } else {
                for (int32_t k = 1; k <= steps; ++k) {
                    cur_slot += static_cast<int64_t>(step) * 8LL;
                    if (!read_vtable_fn(cur_slot, tgt_fn)) {
                        return false; // Fail-Closed: matched vtable lacks valid sibling entry
                    }
                }
            }

            if (!found_any) {
                found_any = true;
                agreed_target = tgt_fn;
                agreed_slot = static_cast<uint32_t>(cur_slot);
            } else if (tgt_fn != agreed_target) {
                return false; // Fail-Closed on ambiguity across vtables
            }
        }
    }

    if (!found_any) return false;
    out_target_rva = agreed_target;
    if (out_vtbl_slot_rva) *out_vtbl_slot_rva = agreed_slot;
    return true;
}

} // namespace

bool Sha256Digest::IsZero() const noexcept {
    uint8_t acc = 0u;
    for (uint8_t b : bytes) acc |= b;
    return acc == 0u;
}

void Sha256Digest::ToHexLower(char out_hex[65]) const noexcept {
    static constexpr char kHex[17] = "0123456789abcdef";
    for (size_t i = 0; i < 32u; ++i) {
        out_hex[i * 2u]      = kHex[(bytes[i] >> 4) & 0x0Fu];
        out_hex[i * 2u + 1u] = kHex[bytes[i] & 0x0Fu];
    }
    out_hex[64] = '\0';
}

bool Sha256Digest::FromHex(const char* hex64) noexcept {
    if (!hex64) return false;
    uint8_t tmp[32]{};
    for (size_t i = 0; i < 32u; ++i) {
        const char c0 = hex64[i * 2u];
        if (c0 == '\0') return false;
        const char c1 = hex64[i * 2u + 1u];
        if (c1 == '\0') return false;
        const int hi = HexCharToNibble(c0);
        const int lo = HexCharToNibble(c1);
        if (hi < 0 || lo < 0) return false;
        tmp[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    if (hex64[64] != '\0') return false;
    std::memcpy(bytes, tmp, 32u);
    return true;
}

bool Sha256Digest::operator==(const Sha256Digest& o) const noexcept {
    return std::memcmp(bytes, o.bytes, 32u) == 0;
}

void Sha256Hasher::Reset() noexcept {
    state_[0] = 0x6a09e667u;
    state_[1] = 0xbb67ae85u;
    state_[2] = 0x3c6ef372u;
    state_[3] = 0xa54ff53au;
    state_[4] = 0x510e527fu;
    state_[5] = 0x9b05688cu;
    state_[6] = 0x1f83d9abu;
    state_[7] = 0x5be0cd19u;
    total_bits_ = 0u;
    buf_len_ = 0u;
    std::memset(buf_, 0, sizeof(buf_));
}

void Sha256Hasher::Update(const void* data, size_t len) noexcept {
    if (!data || len == 0u) return;
    const auto* p = static_cast<const uint8_t*>(data);
    total_bits_ += static_cast<uint64_t>(len) * 8ULL;

    if (buf_len_ > 0u) {
        const size_t need = 64u - buf_len_;
        const size_t take = (len < need) ? len : need;
        std::memcpy(buf_ + buf_len_, p, take);
        buf_len_ += take;
        p += take;
        len -= take;
        if (buf_len_ == 64u) {
            Sha256CompressBlock(state_, buf_);
            buf_len_ = 0u;
        }
    }

    while (len >= 64u) {
        Sha256CompressBlock(state_, p);
        p += 64u;
        len -= 64u;
    }

    if (len > 0u) {
        std::memcpy(buf_, p, len);
        buf_len_ = len;
    }
}

Sha256Digest Sha256Hasher::Final() noexcept {
    buf_[buf_len_++] = 0x80u;
    if (buf_len_ > 56u) {
        std::memset(buf_ + buf_len_, 0, 64u - buf_len_);
        Sha256CompressBlock(state_, buf_);
        buf_len_ = 0u;
    }
    std::memset(buf_ + buf_len_, 0, 56u - buf_len_);
    for (int i = 0; i < 8; ++i) {
        buf_[56 + i] = static_cast<uint8_t>((total_bits_ >> (56 - i * 8)) & 0xFFu);
    }
    Sha256CompressBlock(state_, buf_);

    Sha256Digest digest{};
    for (int i = 0; i < 8; ++i) {
        StoreBe32(digest.bytes + static_cast<size_t>(i) * 4u, state_[i]);
    }
    return digest;
}

Sha256Digest Sha256(const void* data, size_t len) noexcept {
    Sha256Hasher h;
    h.Update(data, len);
    return h.Final();
}

bool ComputeFileSha256(const wchar_t* file_path, Sha256Digest& out) noexcept {
    out = Sha256Digest{};
    if (!file_path || !file_path[0]) return false;

    HANDLE h = CreateFileW(file_path, GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;

    Sha256Hasher hasher;
    uint8_t buf[16384];
    bool ok = true;
    for (;;) {
        DWORD got = 0u;
        if (!ReadFile(h, buf, static_cast<DWORD>(sizeof(buf)), &got, nullptr)) {
            ok = false;
            break;
        }
        if (got == 0u) break;
        hasher.Update(buf, static_cast<size_t>(got));
    }
    CloseHandle(h);
    if (!ok) return false;
    out = hasher.Final();
    return true;
}

bool ComputePeFingerprint(const PeView& pe,
                          PeFingerprint& out,
                          bool compute_file_sha256,
                          const wchar_t* optional_file_path) {
    out = PeFingerprint{};
    if (!pe.valid || !pe.base) return false;

    uint32_t lfanew = 0u;
    uint32_t sec_end = 0u;
    uint32_t exp_rva = 0u;
    uint32_t exp_sz = 0u;
    if (!SafeReadPeLayoutPod(pe.base, lfanew, sec_end, exp_rva, exp_sz)) {
        return false;
    }
    (void)exp_rva;
    (void)exp_sz;

    std::vector<uint8_t> hdr_buf(sec_end);
    if (!detail::SafeCopyBytesPod(pe.base, hdr_buf.data(), sec_end)) {
        return false;
    }

    // Normalize ImageBase and CheckSum to 0 so header_sha256 is immune to ASLR / signing.
    const size_t img_base_off = static_cast<size_t>(lfanew) +
                                offsetof(IMAGE_NT_HEADERS64, OptionalHeader) +
                                offsetof(IMAGE_OPTIONAL_HEADER64, ImageBase);
    const size_t checksum_off = static_cast<size_t>(lfanew) +
                                offsetof(IMAGE_NT_HEADERS64, OptionalHeader) +
                                offsetof(IMAGE_OPTIONAL_HEADER64, CheckSum);
    if (img_base_off + 8u <= hdr_buf.size()) {
        std::memset(hdr_buf.data() + img_base_off, 0, 8u);
    }
    if (checksum_off + 4u <= hdr_buf.size()) {
        std::memset(hdr_buf.data() + checksum_off, 0, 4u);
    }

    Sha256Hasher hasher;
    hasher.Update(hdr_buf.data(), hdr_buf.size());

    // Hash .pdata (pure RVAs, ASLR-invariant & immune to /BREPRO fixed timestamps).
    const uint32_t pdata_span = pe.pdata.ptr ? pe.pdata.SpanSize() : 0u;
    hasher.Update(&pdata_span, sizeof(pdata_span));
    if (pdata_span > 0u) {
        std::array<uint8_t, 16384> chunk{};
        const uintptr_t pdata_addr = reinterpret_cast<uintptr_t>(pe.pdata.ptr);
        uint32_t done = 0u;
        while (done < pdata_span) {
            const uint32_t rem = pdata_span - done;
            const size_t take = (rem < chunk.size()) ? static_cast<size_t>(rem) : chunk.size();
            if (!detail::SafeCopyBytesPod(pdata_addr + done, chunk.data(), take)) {
                return false;
            }
            hasher.Update(chunk.data(), take);
            done += static_cast<uint32_t>(take);
        }
    }

    out.time_date_stamp = pe.timestamp;
    out.size_of_image = pe.size_of_image;
    out.checksum = pe.checksum;
    out.header_sha256 = hasher.Final();

    if (compute_file_sha256) {
        if (optional_file_path && optional_file_path[0]) {
            out.has_file_sha256 = ComputeFileSha256(optional_file_path, out.pe_sha256);
        } else {
            std::vector<wchar_t> mod_path(4096u, L'\0');
            const DWORD n = GetModuleFileNameW(reinterpret_cast<HMODULE>(pe.base),
                                               mod_path.data(),
                                               static_cast<DWORD>(mod_path.size()));
            if (n > 0u && n < mod_path.size()) {
                out.has_file_sha256 = ComputeFileSha256(mod_path.data(), out.pe_sha256);
            }
        }
    }
    return true;
}

bool EnumerateAllChunks(const PeView& pe,
                        uint32_t primary_fn_begin,
                        std::vector<FnChunk>& out_chunks) {
    out_chunks.clear();
    if (!pe.valid || primary_fn_begin == 0u || pe.pdata_fns.empty()) return false;

    uint32_t resolved_primary = 0u;
    uint32_t tmp_cb = 0u;
    uint32_t tmp_ce = 0u;
    if (!pe.LookupPrimaryFunction(primary_fn_begin, resolved_primary, tmp_cb, tmp_ce)) {
        return false;
    }

    uint32_t p_beg = 0u;
    uint32_t p_end = 0u;
    if (pe.LookupFunction(resolved_primary, p_beg, p_end)) {
        out_chunks.push_back(FnChunk{p_beg, p_end, true});
    } else {
        out_chunks.push_back(FnChunk{tmp_cb, tmp_ce, true});
        p_beg = tmp_cb;
        p_end = tmp_ce;
    }

    const auto lo = std::lower_bound(
        pe.pdata_chain_index.begin(), pe.pdata_chain_index.end(), resolved_primary,
        [](const std::pair<uint32_t, uint32_t>& elem, uint32_t key) {
            return elem.first < key;
        });

    for (auto it = lo; it != pe.pdata_chain_index.end() && it->first == resolved_primary; ++it) {
        const uint32_t idx = it->second;
        if (idx >= pe.pdata_fns.size()) continue;
        const auto& rf = pe.pdata_fns[idx];
        if (rf.begin_rva == p_beg && rf.end_rva == p_end) continue;
        out_chunks.push_back(FnChunk{rf.begin_rva, rf.end_rva, false});
    }
    return !out_chunks.empty();
}

bool ResolveIatThunkCallers(const PeView& pe,
                            const char* dll_name_ci,
                            const char* func_name,
                            std::vector<IatCallerHit>& out_callers,
                            bool dedup_by_fn) {
    out_callers.clear();
    if (!pe.valid || !dll_name_ci || !func_name) return false;

    const uint32_t iat_slot_rva = pe.ResolveIatSlot(dll_name_ci, func_name);
    if (iat_slot_rva == 0u) return false;

    std::vector<std::vector<RipXrefHit>> slot_hits;
    BatchFindRipXrefs(pe, &iat_slot_rva, 1u, slot_hits);
    if (slot_hits.empty() || slot_hits[0].empty()) return false;

    auto resolve_primary = [&pe](uint32_t rva, uint32_t fallback_fn) -> uint32_t {
        uint32_t prim = 0u, cb = 0u, ce = 0u;
        if (pe.LookupPrimaryFunction(rva, prim, cb, ce)) return prim;
        if (fallback_fn != 0u && pe.LookupPrimaryFunction(fallback_fn, prim, cb, ce)) return prim;
        return fallback_fn;
    };

    std::vector<IatCallerHit> raw_callers;
    std::vector<uint32_t> thunk_rvas;

    for (const auto& h : slot_hits[0]) {
        const uint8_t* p = pe.RvaToPtr(h.insn_rva, 6u);
        if (!p) continue;

        const bool is_ff15 = (p[0] == 0xFFu && p[1] == 0x15u);
        const bool is_48ff15 = (p[0] == 0x48u && p[1] == 0xFFu && p[2] == 0x15u &&
                                pe.RvaToPtr(h.insn_rva, 7u) != nullptr);
        const bool is_ff25 = (p[0] == 0xFFu && p[1] == 0x25u);
        const bool is_48ff25 = (p[0] == 0x48u && p[1] == 0xFFu && p[2] == 0x25u &&
                                pe.RvaToPtr(h.insn_rva, 7u) != nullptr);

        if (is_ff15 || is_48ff15) {
            uint32_t call_rva = h.insn_rva;
            if (is_ff15 && h.fn_begin == 0u && call_rva > 0u && pe.IsExecRva(call_rva - 1u, 1u)) {
                const uint8_t* prev = pe.RvaToPtr(call_rva - 1u, 1u);
                if (prev && *prev == 0x48u) {
                    call_rva -= 1u;
                }
            }
            const uint32_t prim = resolve_primary(call_rva, h.fn_begin);
            raw_callers.push_back(IatCallerHit{call_rva, prim, 0u, iat_slot_rva});
        } else if (is_ff25 || is_48ff25) {
            uint32_t jmp_rva = h.insn_rva;
            if (is_ff25 && jmp_rva > 0u && pe.IsExecRva(jmp_rva - 1u, 1u)) {
                const uint8_t* prev = pe.RvaToPtr(jmp_rva - 1u, 1u);
                if (prev && *prev == 0x48u && (h.fn_begin == 0u || jmp_rva - 1u >= h.fn_begin)) {
                    const bool prev_is_6b =
                        (jmp_rva >= 6u && pe.IsExecRva(jmp_rva - 6u, 2u) &&
                         pe.RvaToPtr(jmp_rva - 6u, 2u) != nullptr &&
                         pe.RvaToPtr(jmp_rva - 6u, 2u)[0] == 0xFFu &&
                         (pe.RvaToPtr(jmp_rva - 6u, 2u)[1] == 0x25u ||
                          pe.RvaToPtr(jmp_rva - 6u, 2u)[1] == 0x15u));
                    if (!prev_is_6b) {
                        jmp_rva -= 1u;
                    }
                }
            }

            // Detect leading Intel CET ENDBR64 (F3 0F 1E FA) / ENDBR32 (F3 0F 1E FB) before the thunk JMP.
            bool has_leading_endbr = false;
            if (jmp_rva >= 4u && pe.IsExecRva(jmp_rva - 4u, 4u)) {
                const uint8_t* pre4 = pe.RvaToPtr(jmp_rva - 4u, 4u);
                if (pre4 && sig_x64::ResolveCetSafePatchOffset(pre4, 4u) == 4u) {
                    has_leading_endbr = true;
                }
            }

            uint32_t cb = 0u, ce = 0u;
            const bool in_pdata = pe.LookupFunction(jmp_rva, cb, ce);
            const bool is_cet_or_plain_thunk =
                (!in_pdata) ||
                ((ce - cb) <= 16u &&
                 (jmp_rva == cb || (has_leading_endbr && jmp_rva - 4u == cb)));

            if (is_cet_or_plain_thunk) {
                const uint32_t entry_rva = in_pdata
                                               ? cb
                                               : (has_leading_endbr ? (jmp_rva - 4u) : jmp_rva);
                thunk_rvas.push_back(entry_rva);
                if (entry_rva != jmp_rva) {
                    thunk_rvas.push_back(jmp_rva);
                }
            } else {
                // Mid-function tail-call jmp qword ptr [__imp_...]
                const uint32_t prim = resolve_primary(jmp_rva, h.fn_begin);
                raw_callers.push_back(IatCallerHit{jmp_rva, prim, 0u, iat_slot_rva});
            }
        }
    }

    if (!thunk_rvas.empty()) {
        std::sort(thunk_rvas.begin(), thunk_rvas.end());
        thunk_rvas.erase(std::unique(thunk_rvas.begin(), thunk_rvas.end()), thunk_rvas.end());

        std::vector<std::vector<RipXrefHit>> thunk_hits;
        BatchFindRipXrefs(pe, thunk_rvas.data(), thunk_rvas.size(), thunk_hits);
        for (size_t ti = 0; ti < thunk_rvas.size() && ti < thunk_hits.size(); ++ti) {
            const uint32_t trva = thunk_rvas[ti];
            for (const auto& ch : thunk_hits[ti]) {
                if (ch.opcode != 0xE8u && ch.opcode != 0xE9u) continue;
                const uint32_t prim = resolve_primary(ch.insn_rva, ch.fn_begin);
                raw_callers.push_back(IatCallerHit{ch.insn_rva, prim, trva, iat_slot_rva});
            }
        }
    }

    if (raw_callers.empty()) return false;

    // Sort deterministically and deduplicate by primary fn_begin (when dedup_by_fn=true)
    // or by (fn_begin, insn_rva) (when dedup_by_fn=false, preserving multi-callsites).
    std::sort(raw_callers.begin(), raw_callers.end(),
              [](const IatCallerHit& a, const IatCallerHit& b) {
                  if (a.fn_begin != b.fn_begin) return a.fn_begin < b.fn_begin;
                  return a.insn_rva < b.insn_rva;
              });

    out_callers.reserve(raw_callers.size());
    for (const auto& c : raw_callers) {
        if (!out_callers.empty()) {
            const auto& last = out_callers.back();
            if (dedup_by_fn) {
                if (c.fn_begin != 0u && last.fn_begin == c.fn_begin) continue;
                if (c.fn_begin == 0u && last.fn_begin == 0u && last.insn_rva == c.insn_rva) continue;
            } else {
                if (last.fn_begin == c.fn_begin && last.insn_rva == c.insn_rva) continue;
            }
        }
        out_callers.push_back(c);
    }
    return !out_callers.empty();
}

bool ResolveExportPrefix(const PeView& pe,
                         const char* base_name,
                         uint32_t& out_rva) {
    out_rva = 0u;
    if (!pe.valid || !pe.base || !base_name || !base_name[0]) return false;

    uint32_t lfanew = 0u;
    uint32_t sec_end = 0u;
    uint32_t exp_rva = 0u;
    uint32_t exp_sz = 0u;
    if (!SafeReadPeLayoutPod(pe.base, lfanew, sec_end, exp_rva, exp_sz)) {
        return false;
    }
    (void)lfanew;
    (void)sec_end;
    if (exp_rva == 0u || exp_sz < sizeof(IMAGE_EXPORT_DIRECTORY)) return false;

    const auto* exp_dir = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(
        pe.RvaToPtr(exp_rva, sizeof(IMAGE_EXPORT_DIRECTORY)));
    if (!exp_dir) return false;

    const uint32_t num_names = exp_dir->NumberOfNames;
    const uint32_t num_funcs = exp_dir->NumberOfFunctions;
    if (num_names == 0u || num_funcs == 0u || num_names > 1000000u || num_funcs > 1000000u) {
        return false;
    }

    const auto* name_rvas = reinterpret_cast<const uint32_t*>(
        pe.RvaToPtr(exp_dir->AddressOfNames, static_cast<size_t>(num_names) * 4u));
    const auto* ordinals = reinterpret_cast<const uint16_t*>(
        pe.RvaToPtr(exp_dir->AddressOfNameOrdinals, static_cast<size_t>(num_names) * 2u));
    const auto* func_rvas = reinterpret_cast<const uint32_t*>(
        pe.RvaToPtr(exp_dir->AddressOfFunctions, static_cast<size_t>(num_funcs) * 4u));
    if (!name_rvas || !ordinals || !func_rvas) return false;

    const size_t base_len = std::strlen(base_name);
    const uint64_t exp_end = static_cast<uint64_t>(exp_rva) + exp_sz;
    uint32_t mangled_hit = 0u;
    uint32_t mangled_count = 0u;

    for (uint32_t i = 0u; i < num_names; ++i) {
        const uint32_t nrva = name_rvas[i];
        const char* nm = reinterpret_cast<const char*>(pe.RvaToPtr(nrva, 1u));
        if (!nm) continue;

        const size_t avail = static_cast<size_t>(pe.size_of_image - nrva);
        size_t nlen = 0u;
        const size_t cap = (avail < 4096u) ? avail : 4096u;
        while (nlen < cap && nm[nlen] != '\0') ++nlen;
        if (nlen == cap) continue;

        const bool exact_c = (nlen == base_len && std::memcmp(nm, base_name, base_len) == 0);
        const bool msvc_mangled = (!exact_c &&
                                   nlen >= base_len + 3u &&
                                   nm[0] == '?' &&
                                   std::memcmp(nm + 1u, base_name, base_len) == 0 &&
                                   nm[1u + base_len] == '@' &&
                                   nm[2u + base_len] == '@');
        if (!exact_c && !msvc_mangled) continue;

        const uint16_t ord = ordinals[i];
        if (ord >= num_funcs) continue;
        const uint32_t fn_rva = func_rvas[ord];
        if (fn_rva == 0u || fn_rva >= pe.size_of_image) continue;
        // Skip forwarder exports whose RVA points inside the export directory.
        if (fn_rva >= exp_rva && static_cast<uint64_t>(fn_rva) < exp_end) continue;

        if (exact_c) {
            out_rva = fn_rva;
            return true;
        }
        if (mangled_count == 0u) {
            mangled_hit = fn_rva;
        }
        ++mangled_count;
    }

    if (mangled_count == 1u && mangled_hit != 0u) {
        out_rva = mangled_hit;
        return true;
    }
    return false;
}

void BatchFindImm32InText(const PeView& pe,
                          const uint32_t* imms,
                          size_t count,
                          std::vector<std::vector<Imm32Hit>>& out_hits,
                          size_t max_hits_per_imm) {
    out_hits.clear();
    out_hits.resize(count);
    if (!pe.valid || !imms || count == 0u || max_hits_per_imm == 0u) {
        return;
    }

    if (pe.code_index) {
        const PeCodeIndex& idx = *pe.code_index;
        for (size_t i = 0u; i < count; ++i) {
            const uint32_t v = imms[i];
            const auto range = idx.FindImm32Refs(v);
            if (range.first == range.second) continue;
            const size_t avail = static_cast<size_t>(range.second - range.first);
            const size_t take = (avail < max_hits_per_imm) ? avail : max_hits_per_imm;
            auto& dst = out_hits[i];
            dst.reserve(take);
            for (size_t k = 0u; k < take; ++k) {
                const Imm32RefEntry& e = range.first[k];
                dst.push_back(Imm32Hit{e.insn_rva, e.fn_rva, e.imm32, e.opcode});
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
    struct ImmSlot {
        uint32_t key  = 0u;
        uint32_t head = kNil;
    };

    size_t cap = 64u;
    const size_t min_cap = count * 4u;
    while (cap < min_cap) cap <<= 1;
    const size_t tbl_mask = cap - 1u;

    std::vector<ImmSlot> tbl(cap);
    std::vector<uint32_t> dup_next(count, kNil);
    std::vector<uint64_t> bloom(8192u, 0ULL); // 64 KB (524,288-bit) 2-hash Bloom

    for (uint32_t i = 0u; i < static_cast<uint32_t>(count); ++i) {
        const uint32_t v = imms[i];
        const uint32_t h = detail::HashU32Mix(v);
        const uint32_t b1 = h & 0x7FFFFu;
        const uint32_t b2 = ((h * 0x9E3779B1u) >> 13) & 0x7FFFFu;
        bloom[b1 >> 6] |= (1ULL << (b1 & 63u));
        bloom[b2 >> 6] |= (1ULL << (b2 & 63u));

        size_t slot = static_cast<size_t>(h) & tbl_mask;
        while (tbl[slot].head != kNil && tbl[slot].key != v) {
            slot = (slot + 1u) & tbl_mask;
        }
        if (tbl[slot].head == kNil) {
            tbl[slot].key = v;
            tbl[slot].head = i;
        } else {
            dup_next[i] = tbl[slot].head;
            tbl[slot].head = i;
        }
    }

    const uint64_t* const bloom_ptr = bloom.data();
    const ImmSlot* const tbl_ptr = tbl.data();
    auto lookup_imm = [bloom_ptr, tbl_ptr, tbl_mask](uint32_t v) noexcept -> uint32_t {
        const uint32_t h = detail::HashU32Mix(v);
        const uint32_t b1 = h & 0x7FFFFu;
        if ((bloom_ptr[b1 >> 6] & (1ULL << (b1 & 63u))) == 0ULL) return kNil;
        const uint32_t b2 = ((h * 0x9E3779B1u) >> 13) & 0x7FFFFu;
        if ((bloom_ptr[b2 >> 6] & (1ULL << (b2 & 63u))) == 0ULL) return kNil;
        size_t slot = static_cast<size_t>(h) & tbl_mask;
        while (tbl_ptr[slot].head != kNil) {
            if (tbl_ptr[slot].key == v) return tbl_ptr[slot].head;
            slot = (slot + 1u) & tbl_mask;
        }
        return kNil;
    };

    for (const PeSection* sec : exec_secs) {
        const uint8_t* const t_ptr = sec->ptr;
        const uint32_t t_va = sec->va;
        const uint32_t t_len = sec->SpanSize();
        const uint32_t scan_limit = t_len - 3u; // pos + 4 <= t_len -> pos <= t_len - 4

        auto verify_imm32 = [&](uint32_t pos, uint32_t expected_imm, Imm32Hit& out) noexcept -> bool {
            const uint32_t pos_rva = t_va + pos;
            uint32_t primary_beg = 0u, fn_beg = 0u, fn_end = 0u;
            const bool in_fn = pe.LookupPrimaryFunction(pos_rva, primary_beg, fn_beg, fn_end);
            const uint32_t limit_end = (in_fn && fn_end >= t_va && (fn_end - t_va) <= t_len)
                                           ? (fn_end - t_va)
                                           : t_len;

            auto matches_imm_insn = [&](uint32_t insn_off, const sig_x64::InsnInfo& ins) noexcept -> bool {
                if (ins.len == 0u || ins.imm_size != 4u) return false;
                if (ins.is_direct_call_rel32 || ins.is_direct_jmp_rel32 || ins.is_jcc_rel32) return false;
                if (insn_off + ins.imm_off != pos) return false;
                uint32_t got = 0u;
                std::memcpy(&got, t_ptr + insn_off + ins.imm_off, 4u);
                if (got != expected_imm) return false;
                out.insn_rva = t_va + insn_off;
                out.fn_begin = in_fn ? primary_beg : 0u;
                out.imm32 = expected_imm;
                out.opcode = t_ptr[insn_off + ins.opcode_off];
                return true;
            };

            if (in_fn && fn_beg >= t_va && pos_rva >= fn_beg && (pos_rva - fn_beg) <= 131072u) {
                uint32_t cur = fn_beg - t_va;
                bool synced = true;
                while (cur < pos) {
                    const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(t_ptr + cur, limit_end - cur);
                    if (ins.len == 0u) {
                        synced = false;
                        break;
                    }
                    if (cur + ins.len > pos) {
                        return matches_imm_insn(cur, ins);
                    }
                    cur += ins.len;
                }
                if (synced) return false;
            }

            const uint32_t win_floor = (in_fn && fn_beg >= t_va) ? (fn_beg - t_va) : 0u;
            const uint32_t win_start = (pos > win_floor + 64u) ? (pos - 64u) : win_floor;
            uint32_t cur = win_start;
            while (cur < pos) {
                const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(t_ptr + cur, limit_end - cur);
                if (ins.len == 0u) {
                    ++cur;
                    continue;
                }
                if (cur + ins.len > pos) {
                    if (matches_imm_insn(cur, ins)) return true;
                    break;
                }
                cur += ins.len;
            }

            const uint32_t max_back = ((pos - win_floor) < 11u) ? (pos - win_floor) : 11u;
            for (uint32_t back = 1u; back <= max_back; ++back) {
                const uint32_t cand_off = pos - back;
                const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(t_ptr + cand_off, limit_end - cand_off);
                if (matches_imm_insn(cand_off, ins)) return true;
            }
            return false;
        };

        static constexpr uint32_t kChunkSize = 4u * 1024u * 1024u;
        const size_t num_chunks = (static_cast<size_t>(scan_limit) + kChunkSize - 1u) / kChunkSize;
        const unsigned num_threads = (num_chunks > 1u) ? detail::CalcWorkerCount(pe, num_chunks, 8u) : 1u;

        std::vector<std::vector<std::pair<uint32_t, Imm32Hit>>> chunk_hits(num_chunks);
        std::atomic<size_t> next_chunk{0u};

        auto worker_fn = [&]() {
            std::vector<size_t> local_counts(count, 0u);
            for (;;) {
                const size_t c = next_chunk.fetch_add(1u, std::memory_order_relaxed);
                if (c >= num_chunks) break;

                std::fill(local_counts.begin(), local_counts.end(), 0u);
                const uint32_t chunk_beg = (c == 0u) ? 1u : static_cast<uint32_t>(c * kChunkSize);
                const uint32_t chunk_end = (static_cast<uint64_t>(c) * kChunkSize + kChunkSize < scan_limit)
                                               ? static_cast<uint32_t>(c * kChunkSize + kChunkSize)
                                               : scan_limit;
                auto& local_out = chunk_hits[c];

                for (uint32_t pos = chunk_beg; pos < chunk_end; ++pos) {
                    uint32_t val = 0u;
                    std::memcpy(&val, t_ptr + pos, 4u);
                    const uint32_t head = lookup_imm(val);
                    if (head == kNil) continue;
                    if (local_counts[head] >= max_hits_per_imm) continue;

                    Imm32Hit hit{};
                    if (verify_imm32(pos, val, hit)) {
                        local_out.emplace_back(head, hit);
                        ++local_counts[head];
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
                    if (out_hits[idx].size() < max_hits_per_imm) {
                        out_hits[idx].push_back(kv.second);
                    }
                }
            }
        }
    }

    for (size_t i = 0; i < count; ++i) {
        auto& vec = out_hits[i];
        if (vec.size() <= 1u) continue;
        std::sort(vec.begin(), vec.end(), [](const Imm32Hit& a, const Imm32Hit& b) {
            return a.insn_rva < b.insn_rva;
        });
        vec.erase(std::unique(vec.begin(), vec.end(),
                              [](const Imm32Hit& a, const Imm32Hit& b) {
                                  return a.insn_rva == b.insn_rva && a.imm32 == b.imm32;
                              }),
                  vec.end());
    }
}

bool ResolveVtableSibling(const PeView& pe,
                          uint32_t anchor_fn_rva,
                          uint32_t ref_wrapper_fn_rva,
                          int32_t  rel_slot,
                          uint32_t& out_target_rva,
                          uint32_t* out_vtbl_slot_rva) {
    out_target_rva = 0u;
    if (out_vtbl_slot_rva) *out_vtbl_slot_rva = 0u;

    if (!pe.valid || anchor_fn_rva == 0u || !pe.IsExecRva(anchor_fn_rva)) return false;
    if (ref_wrapper_fn_rva != 0u && !pe.IsExecRva(ref_wrapper_fn_rva)) return false;
    if (rel_slot < -512 || rel_slot > 512) return false;

    const uint64_t anchor_va = pe.ptr_base + anchor_fn_rva;
    std::vector<std::vector<uint32_t>> hits;
    ReversePtrScanner::BatchFindQwords(pe, pe.rdata, &anchor_va, 1u, hits, 4096u);
    if (hits.empty() || hits[0].empty()) return false;

    return ResolveVtableSiblingFromHits(pe, anchor_fn_rva, ref_wrapper_fn_rva, rel_slot,
                                        hits[0], out_target_rva, out_vtbl_slot_rva);
}

void BatchResolveVtableSiblings(const PeView& pe,
                                const VtableSiblingQuery* queries,
                                size_t query_count,
                                std::vector<VtableSiblingResult>& out_results) {
    out_results.clear();
    out_results.resize(query_count);
    if (!pe.valid || !queries || query_count == 0u) return;

    std::vector<uint64_t> needles(query_count, 0ULL);
    bool any_valid = false;
    for (size_t i = 0; i < query_count; ++i) {
        const auto& q = queries[i];
        if (q.anchor_fn_rva == 0u || !pe.IsExecRva(q.anchor_fn_rva)) continue;
        if (q.ref_wrapper_fn_rva != 0u && !pe.IsExecRva(q.ref_wrapper_fn_rva)) continue;
        if (q.rel_slot < -512 || q.rel_slot > 512) continue;
        needles[i] = pe.ptr_base + q.anchor_fn_rva;
        any_valid = true;
    }
    if (!any_valid) return;

    std::vector<std::vector<uint32_t>> all_hits;
    ReversePtrScanner::BatchFindQwords(pe, pe.rdata, needles.data(), query_count, all_hits, 4096u);
    if (all_hits.size() != query_count) return;

    for (size_t i = 0; i < query_count; ++i) {
        if (needles[i] == 0ULL || all_hits[i].empty()) continue;
        uint32_t target_rva = 0u;
        uint32_t slot_rva = 0u;
        if (ResolveVtableSiblingFromHits(pe, queries[i].anchor_fn_rva,
                                         queries[i].ref_wrapper_fn_rva,
                                         queries[i].rel_slot,
                                         all_hits[i], target_rva, &slot_rva)) {
            out_results[i].found = true;
            out_results[i].target_rva = target_rva;
            out_results[i].vtbl_slot_rva = slot_rva;
        }
    }
}

PatchSafetyStatus VerifySafeProloguePatchEx(const PeView& pe,
                                            uint32_t primary_fn_rva,
                                            size_t min_bytes,
                                            bool relocatable,
                                            bool live_mt_patch,
                                            size_t& out_patch_offset,
                                            size_t& out_patch_len,
                                            bool* out_has_endbr64) {
    out_patch_offset = 0u;
    out_patch_len = 0u;
    if (out_has_endbr64) *out_has_endbr64 = false;

    if (!pe.valid || primary_fn_rva == 0u || min_bytes == 0u || !pe.IsExecRva(primary_fn_rva)) {
        return PatchSafetyStatus::InvalidRva;
    }

    std::vector<FnChunk> chunks;
    if (!EnumerateAllChunks(pe, primary_fn_rva, chunks) || chunks.empty()) {
        return PatchSafetyStatus::InvalidRva;
    }
    if (!chunks[0].is_primary || chunks[0].begin_rva != primary_fn_rva ||
        chunks[0].end_rva <= chunks[0].begin_rva) {
        return PatchSafetyStatus::InvalidRva;
    }

    const size_t fn_size = static_cast<size_t>(chunks[0].end_rva - chunks[0].begin_rva);
    const uint8_t* fn_bytes = pe.RvaToPtr(primary_fn_rva, fn_size);
    if (!fn_bytes) {
        return PatchSafetyStatus::InvalidRva;
    }

    // (a) Shift past leading Intel CET ENDBR64/ENDBR32 if present.
    const size_t patch_offset = sig_x64::ResolveCetSafePatchOffset(fn_bytes, fn_size);
    if (out_has_endbr64) {
        *out_has_endbr64 = (patch_offset == 4u);
    }
    if (fn_size < patch_offset + min_bytes) {
        return PatchSafetyStatus::TooShort;
    }

    const size_t max_patch = relocatable ? 28u : 24u;
    size_t cur = 0u;
    while (cur < min_bytes) {
        if (patch_offset + cur >= fn_size) {
            return PatchSafetyStatus::TooShort;
        }
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(
            fn_bytes + patch_offset + cur, fn_size - (patch_offset + cur));
        if (ins.len == 0u) {
            return PatchSafetyStatus::DecodeFailed;
        }
        if (patch_offset + cur + ins.len > fn_size) {
            return PatchSafetyStatus::TooShort;
        }
        if (!relocatable) {
            if (ins.has_rip_rel || ins.is_branch_or_call) {
                return PatchSafetyStatus::NonRelocatable;
            }
        } else {
            if (ins.is_branch_or_call && !ins.is_direct_call_rel32 && !ins.is_direct_jmp_rel32) {
                return PatchSafetyStatus::NonRelocatable;
            }
        }
        cur += ins.len;
        if (cur > max_patch) {
            return PatchSafetyStatus::NonRelocatable;
        }
    }

    const size_t patch_len = cur;
    if (patch_len == 0u || patch_offset + patch_len > fn_size) {
        return PatchSafetyStatus::TooShort;
    }

    const int64_t patch_beg_rva = static_cast<int64_t>(primary_fn_rva) + static_cast<int64_t>(patch_offset);
    const int64_t patch_end_rva = patch_beg_rva + static_cast<int64_t>(patch_len);

    // (b) Check E8 return-address tearing and self-targeting RIP/rel32 inside [patch_offset, patch_offset + patch_len).
    size_t off = patch_offset;
    while (off < patch_offset + patch_len) {
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(
            fn_bytes + off, (patch_offset + patch_len) - off);
        if (ins.len == 0u || off + ins.len > patch_offset + patch_len) {
            return PatchSafetyStatus::DecodeFailed;
        }
        if (ins.is_direct_call_rel32) {
            if (off == patch_offset && patch_len > 5u) {
                return PatchSafetyStatus::Offset0CallRel32;
            }
            if (live_mt_patch && (off + ins.len < patch_offset + patch_len)) {
                return PatchSafetyStatus::MidPrologueCallTear;
            }
        }
        if (ins.has_rip_rel && ins.disp_size == 4u) {
            const int64_t tgt = static_cast<int64_t>(primary_fn_rva) +
                                static_cast<int64_t>(off) + ins.len + ins.disp32;
            if (tgt >= patch_beg_rva && tgt < patch_end_rva) {
                return PatchSafetyStatus::SelfTargetInPrologue;
            }
        }
        if (ins.is_direct_call_rel32 || ins.is_direct_jmp_rel32 || ins.is_jcc_rel32) {
            const int64_t tgt = static_cast<int64_t>(primary_fn_rva) +
                                static_cast<int64_t>(off) + ins.len + ins.rel32;
            if (tgt >= patch_beg_rva && tgt < patch_end_rva) {
                return PatchSafetyStatus::SelfTargetInPrologue;
            }
        }
        off += ins.len;
    }

    // (c) Verify primary chunk + ALL UNW_FLAG_CHAININFO cold chunks for inbound branches
    //     landing strictly inside (fn_begin + patch_offset, fn_begin + patch_offset + patch_len).
    for (const auto& ch : chunks) {
        if (ch.end_rva <= ch.begin_rva) continue;
        const size_t span = static_cast<size_t>(ch.end_rva - ch.begin_rva);
        const uint8_t* code = pe.RvaToPtr(ch.begin_rva, span);
        if (!code) {
            return PatchSafetyStatus::InvalidRva;
        }
        size_t coff = 0u;
        while (coff < span) {
            const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(code + coff, span - coff);
            if (ins.len == 0u) {
                ++coff;
                continue;
            }
            if (ins.is_rel8_branch && ins.imm_size == 1u && coff + ins.imm_off < span) {
                const int8_t rel8 = static_cast<int8_t>(code[coff + ins.imm_off]);
                const int64_t tgt = static_cast<int64_t>(ch.begin_rva) +
                                    static_cast<int64_t>(coff) + ins.len + rel8;
                if (tgt > patch_beg_rva && tgt < patch_end_rva) {
                    return ch.is_primary ? PatchSafetyStatus::InboundBranchPrimary
                                         : PatchSafetyStatus::InboundBranchColdChunk;
                }
            } else if (ins.is_direct_call_rel32 || ins.is_direct_jmp_rel32 || ins.is_jcc_rel32) {
                const int64_t tgt = static_cast<int64_t>(ch.begin_rva) +
                                    static_cast<int64_t>(coff) + ins.len + ins.rel32;
                if (tgt > patch_beg_rva && tgt < patch_end_rva) {
                    return ch.is_primary ? PatchSafetyStatus::InboundBranchPrimary
                                         : PatchSafetyStatus::InboundBranchColdChunk;
                }
            }
            coff += ins.len;
        }
    }

    out_patch_offset = patch_offset;
    out_patch_len = patch_len;
    return PatchSafetyStatus::Ok;
}

uint64_t ComputeFnSpp64(const PeView& pe,
                        uint32_t primary_fn_begin,
                        uint32_t max_insns) {
    if (!pe.valid || primary_fn_begin == 0u || max_insns == 0u) return 0ULL;

    std::vector<FnChunk> chunks;
    if (!EnumerateAllChunks(pe, primary_fn_begin, chunks)) return 0ULL;

    uint64_t product = 1ULL;
    uint32_t insn_count = 0u;

    for (const auto& ch : chunks) {
        if (insn_count >= max_insns) break;
        if (ch.end_rva <= ch.begin_rva) continue;
        const uint32_t span = ch.end_rva - ch.begin_rva;
        const uint8_t* code = pe.RvaToPtr(ch.begin_rva, span);
        if (!code) continue;

        uint32_t off = 0u;
        while (off < span && insn_count < max_insns) {
            const DecodedX64Ex ex = DecodeEx(code + off, static_cast<size_t>(span - off));
            if (ex.base.len == 0u) {
                ++off;
                continue;
            }
            const int cat = ClassifyInsnForSpp64(ex);
            if (cat >= 0 && cat < 64) {
                product *= kSppPrimes[cat];
                ++insn_count;
            }
            off += ex.base.len;
        }
    }

    return (insn_count > 0u) ? product : 0ULL;
}

AffineSliceResult BoundedAffineSlicer::SliceAt(const PeView& pe, const AffineSliceQuery& q) {
    AffineSliceResult res{};
    if (!pe.valid || q.target_insn_rva == 0u || !pe.IsExecRva(q.target_insn_rva)) {
        return res;
    }

    uint32_t primary_beg = 0u;
    uint32_t target_chunk_beg = 0u;
    uint32_t target_chunk_end = 0u;
    if (!pe.LookupPrimaryFunction(q.target_insn_rva, primary_beg, target_chunk_beg, target_chunk_end)) {
        return res;
    }
    if (q.fn_begin != 0u && q.fn_begin != primary_beg) {
        uint32_t q_prim = 0u, q_cb = 0u, q_ce = 0u;
        if (!pe.LookupPrimaryFunction(q.fn_begin, q_prim, q_cb, q_ce) || q_prim != primary_beg) {
            return res;
        }
    }
    if (target_chunk_end <= target_chunk_beg ||
        q.target_insn_rva < target_chunk_beg || q.target_insn_rva >= target_chunk_end) {
        return res;
    }

    struct ScopeChunk {
        uint32_t       beg  = 0u;
        uint32_t       end  = 0u;
        const uint8_t* code = nullptr;
    };

    ScopeChunk chunks[2]{};
    size_t num_chunks = 0u;
    if (target_chunk_beg == primary_beg) {
        const uint32_t span = target_chunk_end - target_chunk_beg;
        const uint8_t* code = pe.RvaToPtr(target_chunk_beg, span);
        if (!code) return res;
        chunks[0] = ScopeChunk{target_chunk_beg, target_chunk_end, code};
        num_chunks = 1u;
    } else {
        uint32_t p_beg = 0u;
        uint32_t p_end = 0u;
        if (!pe.LookupFunction(primary_beg, p_beg, p_end) || p_beg != primary_beg || p_end <= p_beg) {
            return res;
        }
        const uint8_t* p_code = pe.RvaToPtr(p_beg, p_end - p_beg);
        const uint8_t* c_code = pe.RvaToPtr(target_chunk_beg, target_chunk_end - target_chunk_beg);
        if (!p_code || !c_code) return res;
        chunks[0] = ScopeChunk{p_beg, p_end, p_code};
        chunks[1] = ScopeChunk{target_chunk_beg, target_chunk_end, c_code};
        num_chunks = 2u;
    }

    auto in_scope = [&](uint32_t rva) noexcept -> bool {
        for (size_t c = 0u; c < num_chunks; ++c) {
            if (rva >= chunks[c].beg && rva < chunks[c].end) return true;
        }
        return false;
    };

    static constexpr size_t kMaxDecodeInsns    = 1024u;
    static constexpr size_t kMaxBlocks         = 96u;
    static constexpr size_t kMaxSwitchTargets  = 16u;

    struct DecodedInsnRec {
        uint32_t     rva           = 0u;
        uint32_t     branch_target = 0u;
        uint8_t      chunk_idx     = 0u;
        uint8_t      term_kind     = 0u;
        DecodedX64Ex ex{};
    };

    std::vector<DecodedInsnRec> insns;
    insns.reserve(256u);
    std::vector<uint32_t> leaders;
    leaders.reserve(128u);
    leaders.push_back(primary_beg);
    leaders.push_back(q.target_insn_rva);

    bool switch_queried = false;
    std::vector<uint32_t> switch_targets;

    auto ensure_switch_targets = [&]() {
        if (switch_queried) return;
        switch_queried = true;
        std::vector<SwitchCaseEntry> cases;
        if (!RecoverSwitchTree(pe, primary_beg, cases) || cases.empty()) return;
        switch_targets.reserve(cases.size());
        for (const auto& c : cases) {
            if (in_scope(c.target_rva)) {
                switch_targets.push_back(c.target_rva);
            }
        }
        if (switch_targets.empty()) return;
        std::sort(switch_targets.begin(), switch_targets.end());
        switch_targets.erase(std::unique(switch_targets.begin(), switch_targets.end()),
                             switch_targets.end());
        if (switch_targets.size() > kMaxSwitchTargets) {
            const uint32_t tgt = q.target_insn_rva;
            std::sort(switch_targets.begin(), switch_targets.end(),
                      [tgt, target_chunk_beg, target_chunk_end](uint32_t a, uint32_t b) noexcept {
                          const bool a_pre = (a >= target_chunk_beg && a < target_chunk_end && a <= tgt);
                          const bool b_pre = (b >= target_chunk_beg && b < target_chunk_end && b <= tgt);
                          if (a_pre != b_pre) return a_pre;
                          const uint32_t da = (a >= tgt) ? (a - tgt) : (tgt - a);
                          const uint32_t db = (b >= tgt) ? (b - tgt) : (tgt - b);
                          if (da != db) return da < db;
                          return a < b;
                      });
            switch_targets.resize(kMaxSwitchTargets);
            std::sort(switch_targets.begin(), switch_targets.end());
        }
    };

    auto decode_chunk = [&](uint8_t cidx, size_t budget, std::vector<DecodedInsnRec>& dst) {
        const ScopeChunk& ch = chunks[cidx];
        const uint32_t span = ch.end - ch.beg;
        leaders.push_back(ch.beg);

        uint32_t off = 0u;
        size_t cnt = 0u;
        while (off < span && cnt < budget) {
            const uint32_t cur_rva = ch.beg + off;
            const DecodedX64Ex ex = DecodeEx(ch.code + off, static_cast<size_t>(span - off));
            if (ex.base.len == 0u) break;

            const uint32_t next_off = off + ex.base.len;
            const uint32_t next_rva = ch.beg + next_off;

            DecodedInsnRec rec{};
            rec.rva = cur_rva;
            rec.chunk_idx = cidx;
            rec.ex = ex;

            if (!ex.is_vex && ex.map == 0u &&
                ((ex.op >= 0x70u && ex.op <= 0x7Fu) || (ex.op >= 0xE0u && ex.op <= 0xE3u)) &&
                ex.base.imm_size == 1u) {
                const int8_t rel8 = static_cast<int8_t>(ch.code[off + ex.base.imm_off]);
                const int64_t tgt = static_cast<int64_t>(cur_rva) + ex.base.len + rel8;
                if (tgt >= 0 && tgt <= 0xFFFFFFFFLL && in_scope(static_cast<uint32_t>(tgt))) {
                    rec.branch_target = static_cast<uint32_t>(tgt);
                    leaders.push_back(rec.branch_target);
                }
                rec.term_kind = 1u;
                if (next_off < span) leaders.push_back(next_rva);
            } else if (!ex.is_vex && ex.map == 1u &&
                       ex.op >= 0x80u && ex.op <= 0x8Fu && ex.base.is_jcc_rel32) {
                const int64_t tgt = static_cast<int64_t>(cur_rva) + ex.base.len + ex.base.rel32;
                if (tgt >= 0 && tgt <= 0xFFFFFFFFLL && in_scope(static_cast<uint32_t>(tgt))) {
                    rec.branch_target = static_cast<uint32_t>(tgt);
                    leaders.push_back(rec.branch_target);
                }
                rec.term_kind = 1u;
                if (next_off < span) leaders.push_back(next_rva);
            } else if (!ex.is_vex && ex.map == 0u &&
                       ((ex.op == 0xEBu && ex.base.imm_size == 1u) ||
                        (ex.op == 0xE9u && ex.base.is_direct_jmp_rel32))) {
                const int64_t rel = (ex.op == 0xEBu)
                                        ? static_cast<int64_t>(static_cast<int8_t>(ch.code[off + ex.base.imm_off]))
                                        : static_cast<int64_t>(ex.base.rel32);
                const int64_t tgt = static_cast<int64_t>(cur_rva) + ex.base.len + rel;
                if (tgt >= 0 && tgt <= 0xFFFFFFFFLL && in_scope(static_cast<uint32_t>(tgt))) {
                    rec.branch_target = static_cast<uint32_t>(tgt);
                    leaders.push_back(rec.branch_target);
                }
                rec.term_kind = 2u;
                if (next_off < span) leaders.push_back(next_rva);
            } else if (!ex.is_vex && ex.map == 0u && ex.op == 0xFFu &&
                       (ex.modrm_reg == 4u || ex.modrm_reg == 5u)) {
                if (ex.modrm_reg == 4u && !ex.base.has_rip_rel) {
                    rec.term_kind = 3u;
                    ensure_switch_targets();
                    for (uint32_t stgt : switch_targets) {
                        leaders.push_back(stgt);
                    }
                } else {
                    rec.term_kind = 4u;
                }
                if (next_off < span) leaders.push_back(next_rva);
            } else if ((!ex.is_vex && ex.map == 0u &&
                        (ex.op == 0xC2u || ex.op == 0xC3u || ex.op == 0xCBu ||
                         ex.op == 0xCFu || ex.op == 0xCCu || ex.op == 0xF4u)) ||
                       (!ex.is_vex && ex.map == 1u && (ex.op == 0x0Bu || ex.op == 0xB9u))) {
                rec.term_kind = 4u;
                if (next_off < span && !(ex.map == 0u && ex.op == 0xCCu && ch.code[next_off] == 0xCCu)) {
                    leaders.push_back(next_rva);
                }
            }

            dst.push_back(rec);
            off = next_off;
            ++cnt;
        }
    };

    if (num_chunks == 1u) {
        decode_chunk(0u, kMaxDecodeInsns, insns);
    } else {
        std::vector<DecodedInsnRec> cold_insns;
        cold_insns.reserve(64u);
        decode_chunk(1u, 512u, cold_insns);
        const size_t prim_budget = (cold_insns.size() < kMaxDecodeInsns)
                                       ? (kMaxDecodeInsns - cold_insns.size())
                                       : 0u;
        std::vector<DecodedInsnRec> prim_insns;
        prim_insns.reserve(256u);
        decode_chunk(0u, prim_budget, prim_insns);

        insns.reserve(prim_insns.size() + cold_insns.size());
        if (chunks[0].beg < chunks[1].beg) {
            insns.insert(insns.end(), prim_insns.begin(), prim_insns.end());
            insns.insert(insns.end(), cold_insns.begin(), cold_insns.end());
        } else {
            insns.insert(insns.end(), cold_insns.begin(), cold_insns.end());
            insns.insert(insns.end(), prim_insns.begin(), prim_insns.end());
        }
    }

    if (insns.empty()) return res;

    auto find_insn_idx = [&](uint32_t rva) noexcept -> size_t {
        const auto it = std::lower_bound(
            insns.begin(), insns.end(), rva,
            [](const DecodedInsnRec& rec, uint32_t key) noexcept { return rec.rva < key; });
        if (it == insns.end() || it->rva != rva) return insns.size();
        return static_cast<size_t>(it - insns.begin());
    };

    if (find_insn_idx(primary_beg) == insns.size() ||
        find_insn_idx(q.target_insn_rva) == insns.size()) {
        return res;
    }

    std::sort(leaders.begin(), leaders.end());
    leaders.erase(std::unique(leaders.begin(), leaders.end()), leaders.end());

    struct RawBlock {
        uint32_t start_rva  = 0u;
        uint32_t insn_beg   = 0u;
        uint32_t insn_end   = 0u;
        uint32_t succ_off   = 0u;
        uint32_t succ_count = 0u;
    };

    std::vector<uint32_t> leader_insns;
    leader_insns.reserve(leaders.size());
    for (uint32_t lrva : leaders) {
        const size_t idx = find_insn_idx(lrva);
        if (idx < insns.size()) {
            leader_insns.push_back(static_cast<uint32_t>(idx));
        }
    }
    if (leader_insns.empty()) return res;
    std::sort(leader_insns.begin(), leader_insns.end());
    leader_insns.erase(std::unique(leader_insns.begin(), leader_insns.end()), leader_insns.end());

    const size_t num_raw_blocks = leader_insns.size();
    std::vector<RawBlock> raw_blocks(num_raw_blocks);
    for (size_t bi = 0u; bi < num_raw_blocks; ++bi) {
        const uint32_t ibeg = leader_insns[bi];
        const uint32_t iend = (bi + 1u < num_raw_blocks)
                                  ? leader_insns[bi + 1u]
                                  : static_cast<uint32_t>(insns.size());
        raw_blocks[bi].start_rva = insns[ibeg].rva;
        raw_blocks[bi].insn_beg = ibeg;
        raw_blocks[bi].insn_end = iend;
    }

    auto find_raw_block = [&](uint32_t rva) noexcept -> uint32_t {
        const auto it = std::lower_bound(
            raw_blocks.begin(), raw_blocks.end(), rva,
            [](const RawBlock& blk, uint32_t key) noexcept { return blk.start_rva < key; });
        if (it == raw_blocks.end() || it->start_rva != rva) return 0xFFFFFFFFu;
        return static_cast<uint32_t>(it - raw_blocks.begin());
    };

    const uint32_t raw_entry_blk = find_raw_block(primary_beg);
    const uint32_t raw_target_blk = find_raw_block(q.target_insn_rva);
    if (raw_entry_blk == 0xFFFFFFFFu || raw_target_blk == 0xFFFFFFFFu) {
        return res;
    }

    std::vector<uint32_t> succ_pool;
    succ_pool.reserve(num_raw_blocks * 2u + 16u);
    for (size_t bi = 0u; bi < num_raw_blocks; ++bi) {
        RawBlock& blk = raw_blocks[bi];
        blk.succ_off = static_cast<uint32_t>(succ_pool.size());
        if (blk.insn_end <= blk.insn_beg) continue;

        const DecodedInsnRec& last = insns[blk.insn_end - 1u];
        auto add_succ = [&](uint32_t dst_blk) {
            if (dst_blk == 0xFFFFFFFFu) return;
            for (uint32_t k = blk.succ_off; k < static_cast<uint32_t>(succ_pool.size()); ++k) {
                if (succ_pool[k] == dst_blk) return;
            }
            succ_pool.push_back(dst_blk);
        };

        if ((last.term_kind == 0u || last.term_kind == 1u) &&
            bi + 1u < num_raw_blocks &&
            insns[blk.insn_end].chunk_idx == last.chunk_idx &&
            insns[blk.insn_end].rva == last.rva + last.ex.base.len) {
            add_succ(static_cast<uint32_t>(bi + 1u));
        }
        if ((last.term_kind == 1u || last.term_kind == 2u) && last.branch_target != 0u) {
            add_succ(find_raw_block(last.branch_target));
        } else if (last.term_kind == 3u) {
            for (uint32_t stgt : switch_targets) {
                add_succ(find_raw_block(stgt));
            }
        }
        blk.succ_count = static_cast<uint32_t>(succ_pool.size()) - blk.succ_off;
    }

    std::vector<uint8_t> dfs_vis(num_raw_blocks, 0u);
    std::vector<std::pair<uint32_t, uint32_t>> dfs_stk;
    dfs_stk.reserve(num_raw_blocks);
    std::vector<uint32_t> postorder;
    postorder.reserve(num_raw_blocks);

    dfs_vis[raw_entry_blk] = 1u;
    dfs_stk.emplace_back(raw_entry_blk, 0u);
    while (!dfs_stk.empty()) {
        const uint32_t u = dfs_stk.back().first;
        uint32_t& ei = dfs_stk.back().second;
        const RawBlock& ub = raw_blocks[u];
        if (ei < ub.succ_count) {
            const uint32_t v = succ_pool[ub.succ_off + ei];
            ++ei;
            if (!dfs_vis[v]) {
                dfs_vis[v] = 1u;
                dfs_stk.emplace_back(v, 0u);
            }
        } else {
            postorder.push_back(u);
            dfs_stk.pop_back();
        }
    }

    const size_t num_rpo = postorder.size();
    if (num_rpo == 0u || num_rpo > kMaxBlocks) return res;

    std::vector<uint32_t> rpo_to_raw(num_rpo);
    std::vector<uint32_t> raw_to_rpo(num_raw_blocks, 0xFFFFFFFFu);
    for (size_t i = 0u; i < num_rpo; ++i) {
        const uint32_t raw_u = postorder[num_rpo - 1u - i];
        rpo_to_raw[i] = raw_u;
        raw_to_rpo[raw_u] = static_cast<uint32_t>(i);
    }

    const uint32_t target_rpo = raw_to_rpo[raw_target_blk];
    if (target_rpo == 0xFFFFFFFFu) return res;

    struct BlockState {
        bool        reachable = false;
        AffineState in{};
    };
    std::vector<BlockState> states(num_rpo);
    states[0].reachable = true;
    if (q.root_arg_reg < kNumGprs) {
        states[0].in.gpr[q.root_arg_reg] = AffineVal{AffineBaseKind::ArgReg, q.root_arg_reg, 0u, {0, 0, 0}, 0u};
    } else {
        static constexpr uint8_t kWin64Args[4] = {1u, 2u, 8u, 9u};
        for (uint8_t r : kWin64Args) {
            states[0].in.gpr[r] = AffineVal{AffineBaseKind::ArgReg, r, 0u, {0, 0, 0}, 0u};
        }
    }

    const uint32_t kMaxBlockVisits = static_cast<uint32_t>(4u * num_rpo);
    uint32_t visits = 0u;
    uint64_t wl[2] = {1ULL, 0ULL};

    while ((wl[0] | wl[1]) != 0ULL) {
        if (visits >= kMaxBlockVisits) return res;

        unsigned long bit = 0u;
        uint32_t u = 0u;
        if (_BitScanForward64(&bit, wl[0])) {
            u = static_cast<uint32_t>(bit);
            wl[0] &= (wl[0] - 1ULL);
        } else if (_BitScanForward64(&bit, wl[1])) {
            u = 64u + static_cast<uint32_t>(bit);
            wl[1] &= (wl[1] - 1ULL);
        } else {
            break;
        }
        ++visits;

        const RawBlock& blk = raw_blocks[rpo_to_raw[u]];
        AffineState cur = states[u].in;
        for (uint32_t ii = blk.insn_beg; ii < blk.insn_end; ++ii) {
            const DecodedInsnRec& rec = insns[ii];
            if (rec.term_kind != 0u) {
                if (!rec.ex.is_vex && rec.ex.map == 0u &&
                    rec.ex.op >= 0xE0u && rec.ex.op <= 0xE2u) {
                    cur.gpr[1] = AffineVal{};
                }
            } else {
                const ScopeChunk& ch = chunks[rec.chunk_idx];
                const uint8_t* insn_ptr = ch.code + (rec.rva - ch.beg);
                StepAffineInsn(rec.ex, insn_ptr, rec.rva, cur);
            }
        }

        for (uint32_t ei = 0u; ei < blk.succ_count; ++ei) {
            const uint32_t raw_v = succ_pool[blk.succ_off + ei];
            const uint32_t v = raw_to_rpo[raw_v];
            if (v >= num_rpo) continue;
            const bool is_back_edge = (v <= u);
            if (!states[v].reachable) {
                states[v].reachable = true;
                states[v].in = cur;
                wl[v >> 6] |= (1ULL << (v & 63u));
            } else if (JoinAffineState(states[v].in, cur, is_back_edge)) {
                wl[v >> 6] |= (1ULL << (v & 63u));
            }
        }
    }

    if (!states[target_rpo].reachable) return res;
    const AffineState& st = states[target_rpo].in;

    const DecodedX64Ex& target_ex = insns[raw_blocks[raw_target_blk].insn_beg].ex;
    if (target_ex.base.len == 0u || !target_ex.is_mem) return res;
    if (target_ex.base.is_evex && target_ex.mod == 1u) return res;

    AffineVal base_val{};
    int32_t disp = 0;
    bool sib_stride_active = false;
    uint32_t sib_stride_val = 0u;
    int32_t sib_disp_val = 0;

    if (target_ex.has_index) {
        if (target_ex.base.has_rip_rel || !IsPowerOfTwoSibScale(target_ex.sib_scale)) {
            return res;
        }
        if (target_ex.base.base_reg < kNumGprs &&
            IsStrideEligibleBase(st.gpr[target_ex.base.base_reg])) {
            base_val = st.gpr[target_ex.base.base_reg];
        } else if (target_ex.sib_scale == 1u &&
                   target_ex.sib_index_reg < kNumGprs &&
                   IsStrideEligibleBase(st.gpr[target_ex.sib_index_reg])) {
            base_val = st.gpr[target_ex.sib_index_reg];
        } else {
            return res;
        }
        disp = target_ex.base.disp32;
        sib_stride_active = true;
        sib_stride_val = target_ex.sib_scale;
        sib_disp_val = target_ex.base.disp32;
    } else if (target_ex.base.has_rip_rel && target_ex.base.disp_size == 4u) {
        const int64_t tgt = static_cast<int64_t>(q.target_insn_rva) + target_ex.base.len + target_ex.base.disp32;
        if (tgt < 0 || tgt > 0x7FFFFFFFLL) return res;
        base_val.kind = AffineBaseKind::Global;
        base_val.root_reg = 0xFFu;
        base_val.deref_lvl = 0u;
        base_val.off[0] = static_cast<int32_t>(tgt);
        disp = 0;
    } else if (target_ex.base.base_reg < kNumGprs) {
        base_val = st.gpr[target_ex.base.base_reg];
        disp = target_ex.base.disp32;
        if (base_val.stride != 0u) {
            sib_stride_active = true;
            sib_stride_val = base_val.stride;
            sib_disp_val = target_ex.base.disp32;
        }
    } else {
        return res;
    }

    if (base_val.kind == AffineBaseKind::Unknown) return res;
    if (q.root_arg_reg < kNumGprs && base_val.root_reg != q.root_arg_reg) return res;
    if (base_val.deref_lvl > 2u) return res;

    res.deref_lvl = base_val.deref_lvl;
    res.offsets[0] = base_val.off[0];
    res.offsets[1] = base_val.off[1];
    res.offsets[2] = base_val.off[2];
    res.has_sib_stride = sib_stride_active;
    res.stride = sib_stride_val;
    res.sib_disp = sib_disp_val;

    int32_t final_off = 0;
    if (!CheckedAddS32(res.offsets[res.deref_lvl], disp, final_off)) return res;
    res.offsets[res.deref_lvl] = final_off;

    ClassifyMemAccess(target_ex, res.access_size, res.is_write);

    uint8_t mask = 0u;
    if (res.deref_lvl == q.expected_derefs) {
        mask |= 0x01u;
    }
    if (final_off >= 0) {
        const uint32_t uoff = static_cast<uint32_t>(final_off);
        const bool in_range = (uoff >= q.min_offset && uoff <= q.max_offset);
        const bool aligned = (q.required_align <= 1u) || ((uoff % q.required_align) == 0u);
        if (in_range && aligned) {
            mask |= 0x02u;
        }
    }
    if (q.expected_access_sz == 0u || res.access_size == q.expected_access_sz) {
        mask |= 0x04u;
    }
    if (q.require_write >= 2u ||
        (q.require_write == 1u && res.is_write) ||
        (q.require_write == 0u && !res.is_write)) {
        mask |= 0x08u;
    }

    const bool stride_ok = (q.expected_stride == 0u) || (res.stride == q.expected_stride);
    res.invariant_mask = mask;
    res.valid = (mask == 0x0Fu) && stride_ok;
    return res;
}

namespace {

bool DecodeImmAluCmp(const DecodedX64Ex& ex,
                     const uint8_t* insn_bytes,
                     uint8_t& out_kind,
                     uint8_t& out_reg,
                     int64_t& out_imm) noexcept {
    // out_kind: 1 = ADD, 2 = SUB, 3 = CMP, 4 = TEST_SELF
    if (ex.is_vex || ex.map != 0u || ex.is_mem) return false;
    const uint8_t op = ex.op;

    if (op == 0x83u && ex.base.imm_size == 1u) {
        if (ex.modrm_reg == 0u) out_kind = 1u;
        else if (ex.modrm_reg == 5u) out_kind = 2u;
        else if (ex.modrm_reg == 7u) out_kind = 3u;
        else return false;
        out_reg = ex.rm_field;
        out_imm = static_cast<int8_t>(insn_bytes[ex.base.imm_off]);
        return true;
    }
    if (op == 0x81u && (ex.base.imm_size == 4u || ex.base.imm_size == 2u)) {
        if (ex.modrm_reg == 0u) out_kind = 1u;
        else if (ex.modrm_reg == 5u) out_kind = 2u;
        else if (ex.modrm_reg == 7u) out_kind = 3u;
        else return false;
        out_reg = ex.rm_field;
        if (ex.base.imm_size == 4u) {
            out_imm = sig_x64::ReadS32(insn_bytes + ex.base.imm_off);
        } else {
            int16_t s16 = 0;
            std::memcpy(&s16, insn_bytes + ex.base.imm_off, 2u);
            out_imm = s16;
        }
        return true;
    }
    if ((op == 0x05u || op == 0x2Du || op == 0x3Du) &&
        (ex.base.imm_size == 4u || ex.base.imm_size == 2u)) {
        out_kind = (op == 0x05u) ? 1u : ((op == 0x2Du) ? 2u : 3u);
        out_reg = 0u;
        if (ex.base.imm_size == 4u) {
            out_imm = sig_x64::ReadS32(insn_bytes + ex.base.imm_off);
        } else {
            int16_t s16 = 0;
            std::memcpy(&s16, insn_bytes + ex.base.imm_off, 2u);
            out_imm = s16;
        }
        return true;
    }
    if (op == 0x80u && ex.base.imm_size == 1u) {
        if (!ex.has_rex && ex.rm_field >= 4u && ex.rm_field <= 7u) return false;
        if (ex.modrm_reg == 0u) out_kind = 1u;
        else if (ex.modrm_reg == 5u) out_kind = 2u;
        else if (ex.modrm_reg == 7u) out_kind = 3u;
        else return false;
        out_reg = ex.rm_field;
        out_imm = static_cast<uint8_t>(insn_bytes[ex.base.imm_off]);
        return true;
    }
    if ((op == 0x04u || op == 0x2Cu || op == 0x3Cu) && ex.base.imm_size == 1u) {
        out_kind = (op == 0x04u) ? 1u : ((op == 0x2Cu) ? 2u : 3u);
        out_reg = 0u;
        out_imm = static_cast<uint8_t>(insn_bytes[ex.base.imm_off]);
        return true;
    }
    if (op == 0xFFu && (ex.modrm_reg == 0u || ex.modrm_reg == 1u)) {
        out_kind = (ex.modrm_reg == 0u) ? 1u : 2u;
        out_reg = ex.rm_field;
        out_imm = 1;
        return true;
    }
    if (op == 0x85u && ex.reg_field == ex.rm_field) {
        out_kind = 4u;
        out_reg = ex.rm_field;
        out_imm = 0;
        return true;
    }
    if (op == 0x84u) {
        if (!ex.has_rex &&
            ((ex.reg_field >= 4u && ex.reg_field <= 7u) ||
             (ex.rm_field >= 4u && ex.rm_field <= 7u))) {
            return false;
        }
        if (ex.reg_field == ex.rm_field) {
            out_kind = 4u;
            out_reg = ex.rm_field;
            out_imm = 0;
            return true;
        }
    }
    return false;
}

bool DecodeJccOrJmp(const DecodedX64Ex& ex,
                    const uint8_t* insn_bytes,
                    uint32_t cur_rva,
                    bool& out_is_uncond_jmp,
                    uint8_t& out_cc,
                    uint32_t& out_target) noexcept {
    out_is_uncond_jmp = false;
    out_cc = 0xFFu;
    out_target = 0u;
    if (ex.is_vex) return false;
    int64_t rel = 0;
    if (ex.map == 0u && ex.op == 0xEBu && ex.base.imm_size == 1u) {
        out_is_uncond_jmp = true;
        rel = static_cast<int8_t>(insn_bytes[ex.base.imm_off]);
    } else if (ex.map == 0u && ex.op == 0xE9u && ex.base.is_direct_jmp_rel32) {
        out_is_uncond_jmp = true;
        rel = ex.base.rel32;
    } else if (ex.map == 0u && ex.op >= 0x70u && ex.op <= 0x7Fu && ex.base.imm_size == 1u) {
        out_cc = static_cast<uint8_t>(ex.op & 0x0Fu);
        rel = static_cast<int8_t>(insn_bytes[ex.base.imm_off]);
    } else if (ex.map == 1u && ex.op >= 0x80u && ex.op <= 0x8Fu && ex.base.is_jcc_rel32) {
        out_cc = static_cast<uint8_t>(ex.op & 0x0Fu);
        rel = ex.base.rel32;
    } else {
        return false;
    }
    const int64_t tgt = static_cast<int64_t>(cur_rva) + static_cast<int64_t>(ex.base.len) + rel;
    if (tgt < 0 || tgt > 0xFFFFFFFFLL) return false;
    out_target = static_cast<uint32_t>(tgt);
    return true;
}

inline bool IsOrderedSplitCc(uint8_t cc) noexcept {
    // JB(2), JAE(3), JBE(6), JA(7), JL(12), JGE(13), JLE(14), JG(15)
    return cc == 0x2u || cc == 0x3u || cc == 0x6u || cc == 0x7u ||
           cc == 0xCu || cc == 0xDu || cc == 0xEu || cc == 0xFu;
}

enum class JmpValKind : uint8_t {
    Unknown       = 0,
    RipAddr       = 1,
    BoundedIndex  = 2,
    IndirectIndex = 3,
    TableOffset   = 4,
    JumpTarget    = 5
};

struct JmpRegVal {
    JmpValKind kind        = JmpValKind::Unknown;
    int64_t    delta       = 0;   // Unknown: cumulative sub delta from original discriminant
    uint32_t   rip_rva     = 0u;  // RipAddr: base RVA (0 for __ImageBase, or table RVA)
    int64_t    base_case   = 0;   // BoundedIndex..JumpTarget: minimum case value
    uint32_t   count       = 0u;  // number of index slots [0..count)
    uint32_t   default_rva = 0u;  // optional default branch target
    uint8_t    shift       = 0u;  // left-shift applied to index (e.g. shl r, 2)
    bool       has_idx_tbl = false;
    uint32_t   idx_tbl_rva = 0u;
    uint8_t    idx_elem_sz = 0u;  // 1 (byte) or 2 (word)
    uint32_t   jmp_tbl_rva = 0u;
    uint32_t   base_rva    = 0u;  // JumpTarget: added base RVA
};

struct JmpBlockState {
    uint32_t  rva            = 0u;
    JmpRegVal gpr[16]{};
    bool      last_cmp_valid = false;
    uint8_t   last_cmp_reg   = 0xFFu;
    int64_t   last_cmp_imm   = 0;
};

void EmitJumpTableCases(const PeView& pe,
                        const std::vector<FnChunk>& chunks,
                        const JmpRegVal& jt,
                        std::vector<SwitchCaseEntry>& out_cases) {
    if (jt.count == 0u || jt.count > 4096u) return;
    if (jt.jmp_tbl_rva == 0u || jt.jmp_tbl_rva >= pe.size_of_image) return;
    if (jt.has_idx_tbl && (jt.idx_tbl_rva == 0u || jt.idx_tbl_rva >= pe.size_of_image ||
                           (jt.idx_elem_sz != 1u && jt.idx_elem_sz != 2u))) {
        return;
    }

    auto in_fn_chunks = [&chunks](uint32_t rva) noexcept -> bool {
        for (const auto& c : chunks) {
            if (rva >= c.begin_rva && rva < c.end_rva) return true;
        }
        return false;
    };

    std::vector<SwitchCaseEntry> cand;
    cand.reserve(jt.count);
    for (uint32_t i = 0u; i < jt.count; ++i) {
        uint32_t tbl_idx = i;
        if (jt.has_idx_tbl) {
            const uint64_t idx_rva64 = static_cast<uint64_t>(jt.idx_tbl_rva) +
                                       static_cast<uint64_t>(i) * static_cast<uint64_t>(jt.idx_elem_sz);
            if (idx_rva64 + jt.idx_elem_sz > static_cast<uint64_t>(pe.size_of_image)) return;
            const uint8_t* ip = pe.RvaToPtr(static_cast<uint32_t>(idx_rva64), jt.idx_elem_sz);
            if (!ip) return;
            if (jt.idx_elem_sz == 1u) {
                tbl_idx = ip[0];
            } else {
                uint16_t u16 = 0u;
                std::memcpy(&u16, ip, 2u);
                tbl_idx = u16;
            }
            if (tbl_idx > 4096u) return;
        }

        const uint64_t entry_rva64 = static_cast<uint64_t>(jt.jmp_tbl_rva) +
                                     static_cast<uint64_t>(tbl_idx) * 4ULL;
        if (entry_rva64 + 4ULL > static_cast<uint64_t>(pe.size_of_image)) return;
        uint32_t raw_u32 = 0u;
        if (!pe.ReadU32(static_cast<uint32_t>(entry_rva64), raw_u32)) return;
        const int64_t tgt64 = static_cast<int64_t>(jt.base_rva) +
                              static_cast<int64_t>(static_cast<int32_t>(raw_u32));
        if (tgt64 <= 0 || tgt64 >= static_cast<int64_t>(pe.size_of_image)) return;
        const uint32_t tgt_rva = static_cast<uint32_t>(tgt64);
        if (!in_fn_chunks(tgt_rva)) return;

        if (jt.default_rva != 0u && tgt_rva == jt.default_rva) continue;
        cand.push_back(SwitchCaseEntry{jt.base_case + static_cast<int64_t>(i), tgt_rva});
    }
    if (!cand.empty()) {
        out_cases.insert(out_cases.end(), cand.begin(), cand.end());
    }
}

void EmitAbsPtrTableCases(const PeView& pe,
                          const std::vector<FnChunk>& chunks,
                          uint32_t jmp_tbl_rva,
                          const JmpRegVal& idx_val,
                          std::vector<SwitchCaseEntry>& out_cases) {
    if (idx_val.shift != 0u) return;
    if (idx_val.count == 0u || idx_val.count > 4096u) return;
    if (jmp_tbl_rva == 0u || jmp_tbl_rva >= pe.size_of_image) return;
    auto in_fn_chunks = [&chunks](uint32_t rva) noexcept -> bool {
        for (const auto& c : chunks) {
            if (rva >= c.begin_rva && rva < c.end_rva) return true;
        }
        return false;
    };

    std::vector<SwitchCaseEntry> cand;
    cand.reserve(idx_val.count);
    for (uint32_t i = 0u; i < idx_val.count; ++i) {
        uint32_t tbl_idx = i;
        if (idx_val.kind == JmpValKind::IndirectIndex) {
            const uint64_t idx_rva64 = static_cast<uint64_t>(idx_val.idx_tbl_rva) +
                                       static_cast<uint64_t>(i) * static_cast<uint64_t>(idx_val.idx_elem_sz);
            if (idx_rva64 + idx_val.idx_elem_sz > static_cast<uint64_t>(pe.size_of_image)) return;
            const uint8_t* ip = pe.RvaToPtr(static_cast<uint32_t>(idx_rva64), idx_val.idx_elem_sz);
            if (!ip) return;
            if (idx_val.idx_elem_sz == 1u) {
                tbl_idx = ip[0];
            } else {
                uint16_t u16 = 0u;
                std::memcpy(&u16, ip, 2u);
                tbl_idx = u16;
            }
            if (tbl_idx > 4096u) return;
        }
        const uint64_t slot_rva64 = static_cast<uint64_t>(jmp_tbl_rva) +
                                    static_cast<uint64_t>(tbl_idx) * 8ULL;
        if (slot_rva64 + 8ULL > static_cast<uint64_t>(pe.size_of_image)) return;
        uint32_t tgt_rva = 0u;
        if (!pe.ReadPtrRva(static_cast<uint32_t>(slot_rva64), tgt_rva)) return;
        if (!in_fn_chunks(tgt_rva)) return;
        if (idx_val.default_rva != 0u && tgt_rva == idx_val.default_rva) continue;
        cand.push_back(SwitchCaseEntry{idx_val.base_case + static_cast<int64_t>(i), tgt_rva});
    }
    if (!cand.empty()) {
        out_cases.insert(out_cases.end(), cand.begin(), cand.end());
    }
}

template <typename KillFn>
void ClobberConservativeSwitchInsn(const DecodedX64Ex& ex,
                                   KillFn&& kill_reg,
                                   bool& last_cmp_valid) noexcept {
    const uint8_t op = ex.op;
    if (!ex.is_vex && ex.map == 0u) {
        if (op == 0x8Bu || op == 0x63u) {
            kill_reg(ex.reg_field);
        } else if (op == 0x8Au) {
            kill_reg(NormalizeGpr8(ex.reg_field, ex.has_rex));
        } else if (op == 0x69u || op == 0x6Bu) {
            kill_reg(ex.reg_field);
            last_cmp_valid = false;
        } else if (op >= 0xB0u && op <= 0xBFu) {
            const uint8_t raw = static_cast<uint8_t>(
                ((op >= 0xB8u) ? (op - 0xB8u) : (op - 0xB0u)) | (ex.rex_b ? 8u : 0u));
            const uint8_t dst = (op <= 0xB7u) ? NormalizeGpr8(raw, ex.has_rex) : raw;
            kill_reg(dst);
        } else if (op >= 0x58u && op <= 0x5Fu) {
            const uint8_t r = static_cast<uint8_t>((op - 0x58u) | (ex.rex_b ? 8u : 0u));
            kill_reg(r);
        } else if (op == 0x8Fu) {
            if (!ex.is_mem) kill_reg(ex.rm_field);
        } else if (op == 0x88u || op == 0xC6u) {
            if (!ex.is_mem) kill_reg(NormalizeGpr8(ex.rm_field, ex.has_rex));
        } else if (op == 0xC7u) {
            if (!ex.is_mem) kill_reg(ex.rm_field);
        } else if (op < 0x38u) {
            const uint8_t low = static_cast<uint8_t>(op & 7u);
            if (low == 0u || low == 1u) {
                if (!ex.is_mem) {
                    kill_reg((low == 0u) ? NormalizeGpr8(ex.rm_field, ex.has_rex) : ex.rm_field);
                }
            } else if (low == 2u || low == 3u) {
                kill_reg((low == 2u) ? NormalizeGpr8(ex.reg_field, ex.has_rex) : ex.reg_field);
            } else if (low == 4u || low == 5u) {
                kill_reg(0u);
            }
            last_cmp_valid = false;
        } else if (op < 0x40u || op == 0x84u || op == 0x85u || op == 0xA8u || op == 0xA9u) {
            last_cmp_valid = false;
        } else if (op == 0x80u || op == 0x81u || op == 0x83u) {
            if (ex.modrm_reg != 7u && !ex.is_mem) {
                kill_reg((op == 0x80u) ? NormalizeGpr8(ex.rm_field, ex.has_rex) : ex.rm_field);
            }
            last_cmp_valid = false;
        } else if (op == 0xC0u || op == 0xC1u || (op >= 0xD0u && op <= 0xD3u)) {
            if (!ex.is_mem) {
                const bool is8 = (op == 0xC0u || op == 0xD0u || op == 0xD2u);
                kill_reg(is8 ? NormalizeGpr8(ex.rm_field, ex.has_rex) : ex.rm_field);
            }
            last_cmp_valid = false;
        } else if (op == 0x86u || op == 0x87u) {
            kill_reg((op == 0x86u) ? NormalizeGpr8(ex.reg_field, ex.has_rex) : ex.reg_field);
            if (!ex.is_mem) {
                kill_reg((op == 0x86u) ? NormalizeGpr8(ex.rm_field, ex.has_rex) : ex.rm_field);
            }
        } else if (op >= 0x90u && op <= 0x97u) {
            if (op != 0x90u || ex.rex_b) {
                kill_reg(0u);
                kill_reg(static_cast<uint8_t>((op - 0x90u) | (ex.rex_b ? 8u : 0u)));
            }
        } else if (op == 0x99u) {
            kill_reg(2u);
        } else if (op == 0xA0u || op == 0xA1u) {
            kill_reg(0u);
        } else if (op == 0xF6u || op == 0xF7u) {
            if (ex.modrm_reg == 2u) {
                if (!ex.is_mem) {
                    kill_reg((op == 0xF6u) ? NormalizeGpr8(ex.rm_field, ex.has_rex) : ex.rm_field);
                }
            } else if (ex.modrm_reg == 3u) {
                if (!ex.is_mem) {
                    kill_reg((op == 0xF6u) ? NormalizeGpr8(ex.rm_field, ex.has_rex) : ex.rm_field);
                }
                last_cmp_valid = false;
            } else if (ex.modrm_reg >= 4u) {
                kill_reg(0u);
                kill_reg(2u);
                last_cmp_valid = false;
            } else {
                last_cmp_valid = false;
            }
        } else if (op == 0xFEu || (op == 0xFFu && ex.modrm_reg <= 1u)) {
            if (!ex.is_mem) {
                kill_reg((op == 0xFEu) ? NormalizeGpr8(ex.rm_field, ex.has_rex) : ex.rm_field);
            }
            last_cmp_valid = false;
        }
    } else if (!ex.is_vex && ex.map == 1u) {
        if (op == 0xB6u || op == 0xB7u || op == 0xBEu || op == 0xBFu ||
            (op >= 0x40u && op <= 0x4Fu) || op == 0xC5u) {
            kill_reg(ex.reg_field);
        } else if (op == 0xAFu || op == 0xBCu || op == 0xBDu || op == 0xB8u) {
            kill_reg(ex.reg_field);
            last_cmp_valid = false;
        } else if (op >= 0x90u && op <= 0x9Fu) {
            if (!ex.is_mem) kill_reg(NormalizeGpr8(ex.rm_field, ex.has_rex));
        } else if (op == 0xA4u || op == 0xA5u || op == 0xACu || op == 0xADu) {
            if (!ex.is_mem) kill_reg(ex.rm_field);
            last_cmp_valid = false;
        } else if (op == 0xABu || op == 0xB3u || op == 0xBBu || op == 0xA3u || op == 0xBAu) {
            if (!ex.is_mem && (op == 0xABu || op == 0xB3u || op == 0xBBu ||
                               (op == 0xBAu && ex.modrm_reg >= 5u && ex.modrm_reg <= 7u))) {
                kill_reg(ex.rm_field);
            }
            last_cmp_valid = false;
        } else if (op == 0xB0u || op == 0xB1u) {
            kill_reg(0u);
            if (!ex.is_mem) {
                kill_reg((op == 0xB0u) ? NormalizeGpr8(ex.rm_field, ex.has_rex) : ex.rm_field);
            }
            last_cmp_valid = false;
        } else if (op == 0xC0u || op == 0xC1u) {
            kill_reg((op == 0xC0u) ? NormalizeGpr8(ex.reg_field, ex.has_rex) : ex.reg_field);
            if (!ex.is_mem) {
                kill_reg((op == 0xC0u) ? NormalizeGpr8(ex.rm_field, ex.has_rex) : ex.rm_field);
            }
            last_cmp_valid = false;
        } else if (op >= 0xC8u && op <= 0xCFu) {
            kill_reg(static_cast<uint8_t>((op - 0xC8u) | (ex.rex_b ? 8u : 0u)));
        } else if (op == 0x31u) {
            kill_reg(0u);
            kill_reg(2u);
        } else if (op == 0xA2u) {
            kill_reg(0u);
            kill_reg(1u);
            kill_reg(2u);
            kill_reg(3u);
        }
    } else if (ex.is_vex && ex.base.modrm_off != 0u) {
        if (ex.map == 2u) {
            if (op == 0xF3u) {
                kill_reg(ex.vex_vvvv);
                last_cmp_valid = false;
            } else if (op == 0xF6u) {
                kill_reg(ex.reg_field);
                kill_reg(ex.vex_vvvv);
            } else if (op == 0xF2u || op == 0xF5u || op == 0xF7u) {
                kill_reg(ex.reg_field);
                if (op == 0xF2u || (op == 0xF5u && ex.vex_pp == 0u) ||
                    (op == 0xF7u && ex.vex_pp == 0u)) {
                    last_cmp_valid = false;
                }
            }
        } else if (ex.map == 3u && op == 0xF0u) {
            kill_reg(ex.reg_field);
        } else if (ex.map == 1u && (op == 0x50u || op == 0xD7u || op == 0x2Cu || op == 0x2Du || op == 0xC5u)) {
            kill_reg(ex.reg_field);
        }
    }
}

void RecoverRvaJumpTables(const PeView& pe,
                          const std::vector<FnChunk>& chunks,
                          std::vector<SwitchCaseEntry>& out_cases) {
    if (chunks.empty()) return;

    auto find_chunk_slice = [&](uint32_t rva, const uint8_t*& out_ptr, uint32_t& out_rem) noexcept -> bool {
        for (const auto& ch : chunks) {
            if (rva >= ch.begin_rva && rva < ch.end_rva) {
                const uint32_t rem = ch.end_rva - rva;
                const uint8_t* p = pe.RvaToPtr(rva, rem);
                if (!p) return false;
                out_ptr = p;
                out_rem = rem;
                return true;
            }
        }
        return false;
    };

    auto in_fn_chunks = [&chunks](uint32_t rva) noexcept -> bool {
        for (const auto& ch : chunks) {
            if (rva >= ch.begin_rva && rva < ch.end_rva) return true;
        }
        return false;
    };

    std::vector<JmpBlockState> worklist;
    worklist.reserve(64u);
    std::unordered_map<uint32_t, uint8_t> visit_count;
    visit_count.reserve(128u);

    for (const auto& ch : chunks) {
        if (ch.is_primary) {
            JmpBlockState init{};
            init.rva = ch.begin_rva;
            worklist.push_back(init);
            break;
        }
    }
    if (worklist.empty()) {
        JmpBlockState init{};
        init.rva = chunks[0].begin_rva;
        worklist.push_back(init);
    }

    auto enqueue = [&](const JmpBlockState& st) {
        if (worklist.size() >= 512u || !in_fn_chunks(st.rva)) return;
        uint8_t& vc = visit_count[st.rva];
        if (vc >= 2u) return;
        ++vc;
        worklist.push_back(st);
    };

    visit_count[worklist[0].rva] = 1u;
    size_t total_steps = 0u;
    static constexpr size_t kMaxTotalSteps = 8192u;
    static constexpr uint32_t kMaxSwitchCount = 4096u;

    for (size_t wi = 0u; wi < worklist.size() && total_steps < kMaxTotalSteps; ++wi) {
        JmpBlockState st = worklist[wi];
        const uint8_t* ptr = nullptr;
        uint32_t rem = 0u;
        if (!find_chunk_slice(st.rva, ptr, rem)) continue;

        uint32_t off = 0u;
        while (off < rem && total_steps < kMaxTotalSteps) {
            const uint32_t cur_rva = st.rva + off;
            const DecodedX64Ex ex = DecodeEx(ptr + off, static_cast<size_t>(rem - off));
            if (ex.base.len == 0u) break;
            ++total_steps;
            const uint32_t next_rva = cur_rva + ex.base.len;

            if (ex.base.is_endbr64 ||
                (!ex.is_vex && ex.map == 0u && ex.op == 0x90u && !ex.rex_b) ||
                (!ex.is_vex && ex.map == 1u && ex.op == 0x1Fu)) {
                off += ex.base.len;
                continue;
            }

            // Branches / jumps
            bool is_uncond_jmp = false;
            uint8_t cc = 0xFFu;
            uint32_t br_tgt = 0u;
            if (DecodeJccOrJmp(ex, ptr + off, cur_rva, is_uncond_jmp, cc, br_tgt)) {
                if (is_uncond_jmp) {
                    JmpBlockState nxt = st;
                    nxt.rva = br_tgt;
                    enqueue(nxt);
                    break;
                }
                if (st.last_cmp_valid && st.last_cmp_reg < 16u &&
                    st.last_cmp_imm >= 0 && st.last_cmp_imm <= static_cast<int64_t>(kMaxSwitchCount)) {
                    const uint8_t r = st.last_cmp_reg;
                    const int64_t base_c = (st.gpr[r].kind == JmpValKind::Unknown) ? st.gpr[r].delta : 0;
                    if (cc == 0x7u || cc == 0x3u) {
                        // JA (<= max) or JAE (< max) to default: fallthrough is bounded!
                        const uint32_t cnt = static_cast<uint32_t>(st.last_cmp_imm) + ((cc == 0x7u) ? 1u : 0u);
                        JmpBlockState taken = st;
                        taken.rva = br_tgt;
                        enqueue(taken);
                        if (cnt > 0u && cnt <= kMaxSwitchCount + 1u) {
                            JmpRegVal bv{};
                            bv.kind = JmpValKind::BoundedIndex;
                            bv.base_case = base_c;
                            bv.count = cnt;
                            bv.default_rva = br_tgt;
                            st.gpr[r] = bv;
                        }
                        off += ex.base.len;
                        continue;
                    }
                    if (cc == 0x6u || cc == 0x2u) {
                        // JBE (<= max) or JB (< max) to in-range dispatch: taken branch is bounded!
                        const uint32_t cnt = static_cast<uint32_t>(st.last_cmp_imm) + ((cc == 0x6u) ? 1u : 0u);
                        JmpBlockState taken = st;
                        taken.rva = br_tgt;
                        if (cnt > 0u && cnt <= kMaxSwitchCount + 1u) {
                            JmpRegVal bv{};
                            bv.kind = JmpValKind::BoundedIndex;
                            bv.base_case = base_c;
                            bv.count = cnt;
                            bv.default_rva = next_rva;
                            taken.gpr[r] = bv;
                        }
                        enqueue(taken);
                        off += ex.base.len;
                        continue;
                    }
                }
                JmpBlockState taken = st;
                taken.rva = br_tgt;
                enqueue(taken);
                off += ex.base.len;
                continue;
            }

            // Terminators / calls
            if (!ex.is_vex && ex.map == 0u &&
                (ex.op == 0xC2u || ex.op == 0xC3u || ex.op == 0xCCu)) {
                break;
            }
            if (!ex.is_vex && ex.map == 1u && ex.op == 0x0Bu) {
                break;
            }
            if (!ex.is_vex && ex.map == 0u &&
                (ex.op == 0xE8u || (ex.op == 0xFFu && (ex.modrm_reg == 2u || ex.modrm_reg == 3u)))) {
                static constexpr uint8_t kVol[7] = {0u, 1u, 2u, 8u, 9u, 10u, 11u};
                for (uint8_t vr : kVol) st.gpr[vr] = JmpRegVal{};
                st.last_cmp_valid = false;
                off += ex.base.len;
                continue;
            }

            // Indirect JMP (FF /4)
            if (!ex.is_vex && ex.map == 0u && ex.op == 0xFFu && ex.modrm_reg == 4u) {
                if (!ex.is_mem) {
                    const JmpRegVal& tv = st.gpr[ex.rm_field];
                    if (tv.kind == JmpValKind::JumpTarget) {
                        EmitJumpTableCases(pe, chunks, tv, out_cases);
                    }
                } else if (ex.has_index && !ex.base.has_rip_rel && ex.sib_scale == 8u &&
                           ex.base.base_reg < 16u && ex.sib_index_reg < 16u) {
                    const JmpRegVal& bv = st.gpr[ex.base.base_reg];
                    const JmpRegVal& iv = st.gpr[ex.sib_index_reg];
                    if (bv.kind == JmpValKind::RipAddr && iv.shift == 0u &&
                        (iv.kind == JmpValKind::BoundedIndex || iv.kind == JmpValKind::IndirectIndex)) {
                        const int64_t tbl64 = static_cast<int64_t>(bv.rip_rva) + ex.base.disp32;
                        if (tbl64 > 0 && tbl64 < static_cast<int64_t>(pe.size_of_image)) {
                            EmitAbsPtrTableCases(pe, chunks, static_cast<uint32_t>(tbl64), iv, out_cases);
                        }
                    }
                }
                break;
            }

            // Immediate ALU / CMP / INC / DEC / TEST
            uint8_t alu_kind = 0u, alu_reg = 0u;
            int64_t alu_imm = 0;
            if (DecodeImmAluCmp(ex, ptr + off, alu_kind, alu_reg, alu_imm)) {
                if (alu_kind == 3u) {
                    st.last_cmp_valid = true;
                    st.last_cmp_reg = alu_reg;
                    st.last_cmp_imm = alu_imm;
                } else if (alu_kind == 4u) {
                    st.last_cmp_valid = true;
                    st.last_cmp_reg = alu_reg;
                    st.last_cmp_imm = 0;
                } else if (alu_kind == 1u || alu_kind == 2u) {
                    const int64_t delta_adj = (alu_kind == 2u) ? alu_imm : -alu_imm;
                    if (st.gpr[alu_reg].kind == JmpValKind::Unknown) {
                        st.gpr[alu_reg].delta += delta_adj;
                    } else {
                        st.gpr[alu_reg] = JmpRegVal{};
                        st.gpr[alu_reg].delta = delta_adj;
                    }
                    st.last_cmp_valid = false;
                }
                off += ex.base.len;
                continue;
            }

            // LEA (8D)
            if (!ex.is_vex && ex.map == 0u && ex.op == 0x8Du && ex.is_mem) {
                const uint8_t dst = ex.reg_field;
                if (ex.base.has_rip_rel && ex.base.disp_size == 4u) {
                    const int64_t tgt = static_cast<int64_t>(cur_rva) + ex.base.len + ex.base.disp32;
                    if (tgt >= 0 && tgt < static_cast<int64_t>(pe.size_of_image)) {
                        JmpRegVal rv{};
                        rv.kind = JmpValKind::RipAddr;
                        rv.rip_rva = static_cast<uint32_t>(tgt);
                        st.gpr[dst] = rv;
                    } else {
                        st.gpr[dst] = JmpRegVal{};
                    }
                } else if (!ex.has_index && ex.base.base_reg < 16u) {
                    const JmpRegVal& src = st.gpr[ex.base.base_reg];
                    if (src.kind == JmpValKind::Unknown) {
                        JmpRegVal nv{};
                        nv.kind = JmpValKind::Unknown;
                        nv.delta = src.delta - static_cast<int64_t>(ex.base.disp32);
                        st.gpr[dst] = nv;
                    } else if (src.kind == JmpValKind::RipAddr) {
                        const int64_t shifted = static_cast<int64_t>(src.rip_rva) + ex.base.disp32;
                        if (shifted >= 0 && shifted < static_cast<int64_t>(pe.size_of_image)) {
                            JmpRegVal nv{};
                            nv.kind = JmpValKind::RipAddr;
                            nv.rip_rva = static_cast<uint32_t>(shifted);
                            st.gpr[dst] = nv;
                        } else {
                            st.gpr[dst] = JmpRegVal{};
                        }
                    } else {
                        st.gpr[dst] = JmpRegVal{};
                    }
                } else if (ex.rex_w && ex.has_index && ex.sib_scale == 1u && ex.base.disp32 == 0 &&
                           ex.base.base_reg < 16u && ex.sib_index_reg < 16u) {
                    const JmpRegVal& a = st.gpr[ex.base.base_reg];
                    const JmpRegVal& b = st.gpr[ex.sib_index_reg];
                    if (a.kind == JmpValKind::TableOffset && b.kind == JmpValKind::RipAddr) {
                        JmpRegVal jt = a;
                        jt.kind = JmpValKind::JumpTarget;
                        jt.base_rva = b.rip_rva;
                        st.gpr[dst] = jt;
                    } else if (b.kind == JmpValKind::TableOffset && a.kind == JmpValKind::RipAddr) {
                        JmpRegVal jt = b;
                        jt.kind = JmpValKind::JumpTarget;
                        jt.base_rva = a.rip_rva;
                        st.gpr[dst] = jt;
                    } else {
                        st.gpr[dst] = JmpRegVal{};
                    }
                } else {
                    st.gpr[dst] = JmpRegVal{};
                }
                off += ex.base.len;
                continue;
            }

            // CDQE (48 98): preserves RAX state
            if (!ex.is_vex && ex.map == 0u && ex.op == 0x98u) {
                off += ex.base.len;
                continue;
            }

            // MOV / MOVSXD reg-to-reg (89 / 8B / 63 !is_mem)
            if (!ex.is_vex && ex.map == 0u && !ex.is_mem &&
                (ex.op == 0x89u || ex.op == 0x8Bu || ex.op == 0x63u)) {
                const uint8_t dst = (ex.op == 0x89u) ? ex.rm_field : ex.reg_field;
                const uint8_t src = (ex.op == 0x89u) ? ex.reg_field : ex.rm_field;
                st.gpr[dst] = st.gpr[src];
                off += ex.base.len;
                continue;
            }

            // MOVZX reg-to-reg (0F B6 / 0F B7 !is_mem)
            if (!ex.is_vex && ex.map == 1u && !ex.is_mem && (ex.op == 0xB6u || ex.op == 0xB7u)) {
                if (ex.op == 0xB6u && !ex.has_rex && ex.rm_field >= 4u && ex.rm_field <= 7u) {
                    st.gpr[ex.reg_field] = JmpRegVal{};
                } else {
                    st.gpr[ex.reg_field] = st.gpr[ex.rm_field];
                }
                off += ex.base.len;
                continue;
            }

            // MOVZX dst, byte/word ptr [base + idx + disp] (indirect index table load!)
            if (!ex.is_vex && ex.map == 1u && ex.is_mem && !ex.base.has_rip_rel &&
                (ex.op == 0xB6u || ex.op == 0xB7u)) {
                const uint8_t dst = ex.reg_field;
                const uint8_t elem_sz = (ex.op == 0xB6u) ? 1u : 2u;
                bool matched_idx = false;
                if (ex.has_index && ex.base.base_reg < 16u && ex.sib_index_reg < 16u) {
                    const JmpRegVal& bv = st.gpr[ex.base.base_reg];
                    const JmpRegVal& iv = st.gpr[ex.sib_index_reg];
                    if (bv.kind == JmpValKind::RipAddr && iv.kind == JmpValKind::BoundedIndex &&
                        static_cast<uint32_t>(ex.sib_scale << iv.shift) == elem_sz) {
                        const int64_t tbl64 = static_cast<int64_t>(bv.rip_rva) + ex.base.disp32;
                        if (tbl64 > 0 && tbl64 < static_cast<int64_t>(pe.size_of_image)) {
                            JmpRegVal nv{};
                            nv.kind = JmpValKind::IndirectIndex;
                            nv.idx_tbl_rva = static_cast<uint32_t>(tbl64);
                            nv.idx_elem_sz = elem_sz;
                            nv.base_case = iv.base_case;
                            nv.count = iv.count;
                            nv.default_rva = iv.default_rva;
                            st.gpr[dst] = nv;
                            matched_idx = true;
                        }
                    } else if (elem_sz == 1u && ex.sib_scale == 1u &&
                               iv.kind == JmpValKind::RipAddr && bv.kind == JmpValKind::BoundedIndex &&
                               bv.shift == 0u) {
                        const int64_t tbl64 = static_cast<int64_t>(iv.rip_rva) + ex.base.disp32;
                        if (tbl64 > 0 && tbl64 < static_cast<int64_t>(pe.size_of_image)) {
                            JmpRegVal nv{};
                            nv.kind = JmpValKind::IndirectIndex;
                            nv.idx_tbl_rva = static_cast<uint32_t>(tbl64);
                            nv.idx_elem_sz = 1u;
                            nv.base_case = bv.base_case;
                            nv.count = bv.count;
                            nv.default_rva = bv.default_rva;
                            st.gpr[dst] = nv;
                            matched_idx = true;
                        }
                    }
                }
                if (!matched_idx) st.gpr[dst] = JmpRegVal{};
                off += ex.base.len;
                continue;
            }

            // MOVSXD / MOV32 dst, dword ptr [r_base + r_idx*4 + disp] (RVA jump table load!)
            if (!ex.is_vex && ex.map == 0u && ex.is_mem && !ex.base.has_rip_rel &&
                (ex.op == 0x63u || (ex.op == 0x8Bu && !ex.rex_w && !ex.has_66))) {
                const uint8_t dst = ex.reg_field;
                bool matched_tbl = false;
                if (ex.has_index && ex.base.base_reg < 16u && ex.sib_index_reg < 16u) {
                    const JmpRegVal& bv = st.gpr[ex.base.base_reg];
                    const JmpRegVal& iv = st.gpr[ex.sib_index_reg];
                    auto try_make_tbl = [&](const JmpRegVal& rip_v, const JmpRegVal& idx_v, uint32_t eff_scale) {
                        if (rip_v.kind != JmpValKind::RipAddr) return;
                        if (idx_v.kind != JmpValKind::BoundedIndex && idx_v.kind != JmpValKind::IndirectIndex) return;
                        if (eff_scale != 4u) return;
                        const int64_t tbl64 = static_cast<int64_t>(rip_v.rip_rva) + ex.base.disp32;
                        if (tbl64 <= 0 || tbl64 >= static_cast<int64_t>(pe.size_of_image)) return;
                        JmpRegVal nv{};
                        nv.kind = JmpValKind::TableOffset;
                        nv.jmp_tbl_rva = static_cast<uint32_t>(tbl64);
                        nv.base_case = idx_v.base_case;
                        nv.count = idx_v.count;
                        nv.default_rva = idx_v.default_rva;
                        if (idx_v.kind == JmpValKind::IndirectIndex) {
                            nv.has_idx_tbl = true;
                            nv.idx_tbl_rva = idx_v.idx_tbl_rva;
                            nv.idx_elem_sz = idx_v.idx_elem_sz;
                        }
                        st.gpr[dst] = nv;
                        matched_tbl = true;
                    };
                    try_make_tbl(bv, iv, static_cast<uint32_t>(ex.sib_scale) << iv.shift);
                    if (!matched_tbl && ex.sib_scale == 1u) {
                        try_make_tbl(iv, bv, 1u << bv.shift);
                    }
                }
                if (!matched_tbl) st.gpr[dst] = JmpRegVal{};
                off += ex.base.len;
                continue;
            }

            // ADD r64, r64 (01 / 03 !is_mem rex_w): r_off += r_base
            if (!ex.is_vex && ex.map == 0u && !ex.is_mem && ex.rex_w &&
                (ex.op == 0x01u || ex.op == 0x03u)) {
                const uint8_t dst = (ex.op == 0x01u) ? ex.rm_field : ex.reg_field;
                const uint8_t src = (ex.op == 0x01u) ? ex.reg_field : ex.rm_field;
                const JmpRegVal& dv = st.gpr[dst];
                const JmpRegVal& sv = st.gpr[src];
                if (dv.kind == JmpValKind::TableOffset && sv.kind == JmpValKind::RipAddr) {
                    JmpRegVal jt = dv;
                    jt.kind = JmpValKind::JumpTarget;
                    jt.base_rva = sv.rip_rva;
                    st.gpr[dst] = jt;
                } else if (sv.kind == JmpValKind::TableOffset && dv.kind == JmpValKind::RipAddr) {
                    JmpRegVal jt = sv;
                    jt.kind = JmpValKind::JumpTarget;
                    jt.base_rva = dv.rip_rva;
                    st.gpr[dst] = jt;
                } else {
                    st.gpr[dst] = JmpRegVal{};
                }
                st.last_cmp_valid = false;
                off += ex.base.len;
                continue;
            }

            // SHL r, imm8 (C1 /4)
            if (!ex.is_vex && ex.map == 0u && !ex.is_mem && ex.op == 0xC1u &&
                ex.modrm_reg == 4u && ex.base.imm_size == 1u) {
                const uint8_t dst = ex.rm_field;
                const uint8_t sh = ptr[off + ex.base.imm_off];
                if ((st.gpr[dst].kind == JmpValKind::BoundedIndex ||
                     st.gpr[dst].kind == JmpValKind::IndirectIndex) &&
                    sh <= 3u && st.gpr[dst].shift + sh <= 3u) {
                    st.gpr[dst].shift = static_cast<uint8_t>(st.gpr[dst].shift + sh);
                } else {
                    st.gpr[dst] = JmpRegVal{};
                }
                st.last_cmp_valid = false;
                off += ex.base.len;
                continue;
            }

            // Conservative clobber for other instructions that write a GPR or flags.
            ClobberConservativeSwitchInsn(
                ex,
                [&st](uint8_t r) noexcept {
                    if (r < 16u) st.gpr[r] = JmpRegVal{};
                },
                st.last_cmp_valid);

            off += ex.base.len;
        }
    }
}

struct TreeNodeState {
    uint32_t rva                 = 0u;
    bool     tracked[16]{};
    int64_t  delta[16]{};
    bool     last_cmp_valid      = false;
    uint8_t  last_cmp_reg        = 0xFFu;
    int64_t  last_cmp_imm        = 0;
    uint8_t  non_dispatch_budget = 4u;
};

void RecoverCmpSubSwitchTrees(const PeView& pe,
                              const std::vector<FnChunk>& chunks,
                              std::vector<SwitchCaseEntry>& out_cases) {
    if (chunks.empty()) return;

    auto find_chunk_slice = [&](uint32_t rva, const uint8_t*& out_ptr, uint32_t& out_rem) noexcept -> bool {
        for (const auto& ch : chunks) {
            if (rva >= ch.begin_rva && rva < ch.end_rva) {
                const uint32_t rem = ch.end_rva - rva;
                const uint8_t* p = pe.RvaToPtr(rva, rem);
                if (!p) return false;
                out_ptr = p;
                out_rem = rem;
                return true;
            }
        }
        return false;
    };

    auto in_fn_chunks = [&chunks](uint32_t rva) noexcept -> bool {
        for (const auto& ch : chunks) {
            if (rva >= ch.begin_rva && rva < ch.end_rva) return true;
        }
        return false;
    };

    // Track (rva, reg) pairs already consumed by an accepted higher-level switch tree.
    std::unordered_map<uint64_t, bool> consumed_roots;
    consumed_roots.reserve(64u);

    auto make_root_key = [](uint32_t rva, uint8_t reg) noexcept -> uint64_t {
        return (static_cast<uint64_t>(rva) << 4u) | static_cast<uint64_t>(reg & 0x0Fu);
    };

    // Scan chunks in ascending RVA order so tree roots are explored before their child subtrees.
    for (const auto& ch : chunks) {
        if (ch.end_rva <= ch.begin_rva) continue;
        const uint32_t span = ch.end_rva - ch.begin_rva;
        const uint8_t* code = pe.RvaToPtr(ch.begin_rva, span);
        if (!code) continue;

        uint32_t off = 0u;
        while (off < span) {
            const uint32_t start_rva = ch.begin_rva + off;
            const DecodedX64Ex ex = DecodeEx(code + off, static_cast<size_t>(span - off));
            if (ex.base.len == 0u) {
                ++off;
                continue;
            }

            uint8_t alu_kind = 0u, root_reg = 0u;
            int64_t alu_imm = 0;
            if (DecodeImmAluCmp(ex, code + off, alu_kind, root_reg, alu_imm) &&
                root_reg != 4u && root_reg != 5u &&
                consumed_roots.find(make_root_key(start_rva, root_reg)) == consumed_roots.end()) {
                // Quick pre-check: instruction must be followed within <= 4 insns by a conditional branch.
                bool has_nearby_jcc = false;
                uint32_t probe_off = off + ex.base.len;
                for (int k = 0; k < 4 && probe_off < span; ++k) {
                    const DecodedX64Ex pex = DecodeEx(code + probe_off, static_cast<size_t>(span - probe_off));
                    if (pex.base.len == 0u) break;
                    bool uj = false;
                    uint8_t pcc = 0xFFu;
                    uint32_t ptgt = 0u;
                    if (DecodeJccOrJmp(pex, code + probe_off, ch.begin_rva + probe_off, uj, pcc, ptgt)) {
                        if (!uj && (pcc == 0x4u || pcc == 0x5u || IsOrderedSplitCc(pcc))) {
                            has_nearby_jcc = true;
                        }
                        break;
                    }
                    probe_off += pex.base.len;
                }

                if (has_nearby_jcc) {
                    TreeNodeState init{};
                    init.rva = start_rva;
                    init.tracked[root_reg] = true;
                    init.delta[root_reg] = 0;

                    std::vector<TreeNodeState> wl;
                    wl.reserve(32u);
                    wl.push_back(init);

                    std::unordered_map<uint32_t, uint8_t> local_visits;
                    local_visits.reserve(64u);
                    local_visits[start_rva] = 1u;

                    std::vector<SwitchCaseEntry> tree_cases;
                    std::vector<std::pair<uint32_t, uint8_t>> touched_dispatch;

                    auto push_state = [&](const TreeNodeState& ns) {
                        if (wl.size() >= 128u || !in_fn_chunks(ns.rva)) return;
                        uint8_t& vc = local_visits[ns.rva];
                        if (vc >= 2u) return;
                        ++vc;
                        wl.push_back(ns);
                    };

                    size_t steps = 0u;
                    for (size_t wi = 0u; wi < wl.size() && steps < 512u; ++wi) {
                        TreeNodeState st = wl[wi];
                        const uint8_t* ptr = nullptr;
                        uint32_t rem = 0u;
                        if (!find_chunk_slice(st.rva, ptr, rem)) continue;

                        uint32_t loff = 0u;
                        while (loff < rem && steps < 512u) {
                            const uint32_t cur_rva = st.rva + loff;
                            const DecodedX64Ex tex = DecodeEx(ptr + loff, static_cast<size_t>(rem - loff));
                            if (tex.base.len == 0u) break;
                            ++steps;
                            const uint32_t next_rva = cur_rva + tex.base.len;

                            if (tex.base.is_endbr64 ||
                                (!tex.is_vex && tex.map == 0u && tex.op == 0x90u && !tex.rex_b) ||
                                (!tex.is_vex && tex.map == 1u && tex.op == 0x1Fu)) {
                                loff += tex.base.len;
                                continue;
                            }

                            // Stop on call / ret / int3 / ud2 / indirect jmp
                            if (!tex.is_vex && tex.map == 0u &&
                                (tex.op == 0xE8u || tex.op == 0xC2u || tex.op == 0xC3u || tex.op == 0xCCu ||
                                 (tex.op == 0xFFu && tex.modrm_reg >= 2u && tex.modrm_reg <= 5u))) {
                                break;
                            }
                            if (!tex.is_vex && tex.map == 1u && tex.op == 0x0Bu) {
                                break;
                            }

                            // Stop on memory writes (dispatch blocks don't write memory)
                            if (tex.is_mem) {
                                uint8_t acc_sz = 0u;
                                bool is_wr = false;
                                ClassifyMemAccess(tex, acc_sz, is_wr);
                                if (is_wr) break;
                            }

                            bool uj = false;
                            uint8_t cc = 0xFFu;
                            uint32_t br_tgt = 0u;
                            if (DecodeJccOrJmp(tex, ptr + loff, cur_rva, uj, cc, br_tgt)) {
                                if (uj) {
                                    TreeNodeState nxt = st;
                                    nxt.rva = br_tgt;
                                    push_state(nxt);
                                    break;
                                }
                                if (!st.last_cmp_valid || st.last_cmp_reg >= 16u ||
                                    !st.tracked[st.last_cmp_reg]) {
                                    break;
                                }
                                const int64_t cval = st.last_cmp_imm + st.delta[st.last_cmp_reg];
                                if (cc == 0x4u) {
                                    if (in_fn_chunks(br_tgt)) {
                                        tree_cases.push_back(SwitchCaseEntry{cval, br_tgt});
                                    }
                                    loff += tex.base.len;
                                    continue;
                                }
                                if (cc == 0x5u) {
                                    if (in_fn_chunks(next_rva) && in_fn_chunks(br_tgt) && br_tgt != next_rva) {
                                        tree_cases.push_back(SwitchCaseEntry{cval, next_rva});
                                        TreeNodeState nxt = st;
                                        nxt.rva = br_tgt;
                                        push_state(nxt);
                                    }
                                    break;
                                }
                                if (IsOrderedSplitCc(cc)) {
                                    if (in_fn_chunks(br_tgt)) {
                                        TreeNodeState taken = st;
                                        taken.rva = br_tgt;
                                        push_state(taken);
                                    }
                                    loff += tex.base.len;
                                    continue;
                                }
                                break;
                            }

                            uint8_t tk = 0u, tr = 0u;
                            int64_t timm = 0;
                            if (DecodeImmAluCmp(tex, ptr + loff, tk, tr, timm)) {
                                if (st.tracked[tr]) {
                                    if (tk == 2u) {
                                        st.delta[tr] += timm;
                                        st.last_cmp_valid = true;
                                        st.last_cmp_reg = tr;
                                        st.last_cmp_imm = 0;
                                    } else if (tk == 1u) {
                                        st.delta[tr] -= timm;
                                        st.last_cmp_valid = true;
                                        st.last_cmp_reg = tr;
                                        st.last_cmp_imm = 0;
                                    } else if (tk == 3u) {
                                        st.last_cmp_valid = true;
                                        st.last_cmp_reg = tr;
                                        st.last_cmp_imm = timm;
                                    } else if (tk == 4u) {
                                        st.last_cmp_valid = true;
                                        st.last_cmp_reg = tr;
                                        st.last_cmp_imm = 0;
                                    }
                                    st.non_dispatch_budget = 4u;
                                    touched_dispatch.emplace_back(cur_rva, tr);
                                } else {
                                    st.last_cmp_valid = false;
                                    if (st.non_dispatch_budget == 0u) break;
                                    --st.non_dispatch_budget;
                                }
                                loff += tex.base.len;
                                continue;
                            }

                            // Copy / offset-adjust instructions that preserve flags
                            if (!tex.is_vex && tex.map == 0u && !tex.is_mem &&
                                (tex.op == 0x89u || tex.op == 0x8Bu || tex.op == 0x63u)) {
                                const uint8_t dst = (tex.op == 0x89u) ? tex.rm_field : tex.reg_field;
                                const uint8_t src = (tex.op == 0x89u) ? tex.reg_field : tex.rm_field;
                                st.tracked[dst] = st.tracked[src];
                                st.delta[dst] = st.delta[src];
                                loff += tex.base.len;
                                continue;
                            }
                            if (!tex.is_vex && tex.map == 1u && !tex.is_mem &&
                                (tex.op == 0xB6u || tex.op == 0xB7u)) {
                                if (tex.op == 0xB6u && !tex.has_rex &&
                                    tex.rm_field >= 4u && tex.rm_field <= 7u) {
                                    st.tracked[tex.reg_field] = false;
                                } else {
                                    st.tracked[tex.reg_field] = st.tracked[tex.rm_field];
                                    st.delta[tex.reg_field] = st.delta[tex.rm_field];
                                }
                                loff += tex.base.len;
                                continue;
                            }
                            if (!tex.is_vex && tex.map == 0u && tex.op == 0x98u) {
                                loff += tex.base.len;
                                continue;
                            }
                            if (!tex.is_vex && tex.map == 0u && tex.op == 0x8Du && tex.is_mem) {
                                const uint8_t dst = tex.reg_field;
                                if (!tex.has_index && !tex.base.has_rip_rel &&
                                    tex.base.base_reg < 16u && st.tracked[tex.base.base_reg]) {
                                    st.tracked[dst] = true;
                                    st.delta[dst] = st.delta[tex.base.base_reg] -
                                                    static_cast<int64_t>(tex.base.disp32);
                                } else {
                                    st.tracked[dst] = false;
                                }
                                loff += tex.base.len;
                                continue;
                            }

                            // Non-dispatch instruction: clobber written GPR and burn budget.
                            if (st.non_dispatch_budget == 0u) break;
                            --st.non_dispatch_budget;
                            ClobberConservativeSwitchInsn(
                                tex,
                                [&st](uint8_t r) noexcept {
                                    if (r < 16u) st.tracked[r] = false;
                                },
                                st.last_cmp_valid);
                            bool any_tracked = false;
                            for (size_t r = 0u; r < 16u; ++r) {
                                if (st.tracked[r]) {
                                    any_tracked = true;
                                    break;
                                }
                            }
                            if (!any_tracked) break;

                            loff += tex.base.len;
                        }
                    }

                    if (tree_cases.size() >= 2u) {
                        std::sort(tree_cases.begin(), tree_cases.end(),
                                  [](const SwitchCaseEntry& a, const SwitchCaseEntry& b) noexcept {
                                      if (a.case_value != b.case_value) return a.case_value < b.case_value;
                                      return a.target_rva < b.target_rva;
                                  });
                        tree_cases.erase(
                            std::unique(tree_cases.begin(), tree_cases.end(),
                                        [](const SwitchCaseEntry& a, const SwitchCaseEntry& b) noexcept {
                                            return a.case_value == b.case_value && a.target_rva == b.target_rva;
                                        }),
                            tree_cases.end());

                        size_t distinct_vals = 1u;
                        for (size_t ci = 1u; ci < tree_cases.size(); ++ci) {
                            if (tree_cases[ci].case_value != tree_cases[ci - 1u].case_value) {
                                ++distinct_vals;
                            }
                        }
                        if (distinct_vals >= 2u) {
                            out_cases.insert(out_cases.end(), tree_cases.begin(), tree_cases.end());
                            for (const auto& td : touched_dispatch) {
                                consumed_roots[make_root_key(td.first, td.second)] = true;
                            }
                        }
                    }
                }
            }

            off += ex.base.len;
        }
    }
}

} // namespace

bool RecoverSwitchTree(const PeView& pe,
                       uint32_t fn_rva,
                       std::vector<SwitchCaseEntry>& out_cases) {
    out_cases.clear();
    if (!pe.valid || fn_rva == 0u || !pe.IsExecRva(fn_rva, 1u)) return false;

    std::vector<FnChunk> chunks;
    if (!EnumerateAllChunks(pe, fn_rva, chunks) || chunks.empty()) {
        // Fallback for leaf functions without a .pdata entry: bound by the containing
        // executable section end, the next .pdata function start, and a 4KB cap.
        uint32_t sec_end = 0u;
        if (pe.text.ContainsRva(fn_rva, 1u)) {
            sec_end = pe.text.va + pe.text.SpanSize();
        } else {
            for (const auto& s : pe.all_sections) {
                if ((s.characteristics & IMAGE_SCN_MEM_EXECUTE) != 0u && s.ContainsRva(fn_rva, 1u)) {
                    sec_end = s.va + s.SpanSize();
                    break;
                }
            }
        }
        if (sec_end <= fn_rva) return false;
        uint32_t leaf_end = sec_end;
        if (!pe.pdata_fns.empty()) {
            auto it = std::upper_bound(
                pe.pdata_fns.begin(), pe.pdata_fns.end(), fn_rva,
                [](uint32_t val, const RuntimeFn& fn) noexcept { return val < fn.begin_rva; });
            if (it != pe.pdata_fns.end() && it->begin_rva > fn_rva && it->begin_rva < leaf_end) {
                leaf_end = it->begin_rva;
            }
        }
        if (leaf_end - fn_rva > 4096u) {
            leaf_end = fn_rva + 4096u;
        }
        chunks.push_back(FnChunk{fn_rva, leaf_end, true});
    }

    RecoverRvaJumpTables(pe, chunks, out_cases);
    RecoverCmpSubSwitchTrees(pe, chunks, out_cases);

    if (out_cases.empty()) return false;

    std::sort(out_cases.begin(), out_cases.end(),
              [](const SwitchCaseEntry& a, const SwitchCaseEntry& b) noexcept {
                  if (a.case_value != b.case_value) return a.case_value < b.case_value;
                  return a.target_rva < b.target_rva;
              });
    out_cases.erase(
        std::unique(out_cases.begin(), out_cases.end(),
                    [](const SwitchCaseEntry& a, const SwitchCaseEntry& b) noexcept {
                        return a.case_value == b.case_value && a.target_rva == b.target_rva;
                    }),
        out_cases.end());
    return !out_cases.empty();
}

bool OverrideTable::LoadFromFile(const wchar_t* json_path,
                                 const PeFingerprint& fp,
                                 const PeView* verify_pe) {
    *this = OverrideTable{};
    if (!json_path || !json_path[0]) return false;

    HANDLE h = CreateFileW(json_path, GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;

    LARGE_INTEGER fsz{};
    static constexpr uint64_t kMaxOverrideFileBytes = 256u * 1024u;
    if (!GetFileSizeEx(h, &fsz) || fsz.QuadPart <= 0 ||
        static_cast<uint64_t>(fsz.QuadPart) > kMaxOverrideFileBytes) {
        CloseHandle(h);
        return false;
    }

    const size_t nbytes = static_cast<size_t>(fsz.QuadPart);
    std::string content(nbytes, '\0');
    DWORD got = 0u;
    const BOOL ok = ReadFile(h, content.data(), static_cast<DWORD>(nbytes), &got, nullptr);
    CloseHandle(h);
    if (!ok || static_cast<size_t>(got) != nbytes) return false;

    return ParseFromString(content.data(), content.size(), fp, verify_pe);
}

bool OverrideTable::ParseFromString(const char* json_text,
                                    size_t len,
                                    const PeFingerprint& fp,
                                    const PeView* verify_pe) {
    *this = OverrideTable{};
    static constexpr size_t kMaxOverrideBytes = 256u * 1024u;
    if (!json_text || len == 0u || len > kMaxOverrideBytes) return false;
    if (fp.size_of_image == 0u) return false;

    JsonVal root;
    HardenedJsonParser parser(json_text, len);
    if (!parser.ParseRootObject(root)) return false;

    // Optional top-level status gate: if present, must be "VERIFIED".
    if (const JsonVal* top_status = root.Find("status")) {
        if (top_status->kind != JsonVal::Kind::Str || top_status->sval != "VERIFIED") {
            return false;
        }
    }

    auto match_pe_identity = [&fp](const JsonVal& obj,
                                   uint32_t& out_size_of_image,
                                   Sha256Digest& out_sha) noexcept -> bool {
        const JsonVal* id_obj = &obj;
        if (!obj.Find("size_of_image") && !obj.Find("pe_sha256")) {
            if (const JsonVal* pe_sub = obj.Find("pe")) {
                if (pe_sub->kind == JsonVal::Kind::Obj) id_obj = pe_sub;
            }
        }

        const JsonVal* sz_jv = id_obj->Find("size_of_image");
        uint32_t json_sz = 0u;
        if (!sz_jv || !ParseJsonU32(*sz_jv, json_sz) ||
            json_sz == 0u || json_sz != fp.size_of_image) {
            return false;
        }

        const JsonVal* sha_jv = id_obj->Find("pe_sha256");
        if (!sha_jv || sha_jv->kind != JsonVal::Kind::Str) return false;
        Sha256Digest parsed_sha{};
        if (!parsed_sha.FromHex(sha_jv->sval.c_str()) || parsed_sha.IsZero()) return false;

        const bool matches_file_sha = (fp.has_file_sha256 && !fp.pe_sha256.IsZero() && parsed_sha == fp.pe_sha256);
        const bool matches_hdr_sha = (!fp.header_sha256.IsZero() && parsed_sha == fp.header_sha256);
        if (!matches_file_sha && !matches_hdr_sha) return false;

        if (const JsonVal* hdr_jv = id_obj->Find("header_sha256")) {
            if (hdr_jv->kind != JsonVal::Kind::Str) return false;
            Sha256Digest parsed_hdr{};
            if (!parsed_hdr.FromHex(hdr_jv->sval.c_str()) || parsed_hdr.IsZero()) return false;
            if (fp.header_sha256.IsZero() || parsed_hdr != fp.header_sha256) return false;
        }

        out_size_of_image = json_sz;
        out_sha = parsed_sha;
        return true;
    };

    const JsonVal* active_profile = nullptr;
    uint32_t json_size_of_image = 0u;
    Sha256Digest parsed_sha{};

    if (const JsonVal* profiles_jv = root.Find("profiles")) {
        if (profiles_jv->kind != JsonVal::Kind::Arr) return false;
        for (const auto& prof : profiles_jv->arr) {
            if (prof.kind != JsonVal::Kind::Obj) return false;
            if (const JsonVal* p_status = prof.Find("status")) {
                if (p_status->kind != JsonVal::Kind::Str) return false;
                if (p_status->sval != "VERIFIED") continue;
            }
            uint32_t cand_sz = 0u;
            Sha256Digest cand_sha{};
            if (match_pe_identity(prof, cand_sz, cand_sha)) {
                if (active_profile != nullptr) {
                    return false; // Fail-Closed on ambiguous duplicate matching profiles
                }
                active_profile = &prof;
                json_size_of_image = cand_sz;
                parsed_sha = cand_sha;
            }
        }
        if (!active_profile) return false;
    } else {
        if (!match_pe_identity(root, json_size_of_image, parsed_sha)) return false;
        active_profile = &root;
    }

    auto parse_kv_map = [](const JsonVal* map_jv,
                           std::unordered_map<std::string, uint32_t>& dst,
                           bool is_offset) -> bool {
        if (!map_jv) return true;
        if (map_jv->kind != JsonVal::Kind::Obj) return false;
        for (const auto& kv : map_jv->obj) {
            if (kv.first.empty()) return false;
            const JsonVal& v = kv.second;
            if (v.kind == JsonVal::Kind::Int || v.kind == JsonVal::Kind::Str) {
                uint32_t num = 0u;
                if (!ParseJsonU32(v, num)) return false;
                dst[kv.first] = num;
            } else if (v.kind == JsonVal::Kind::Obj) {
                if (const JsonVal* st = v.Find("status")) {
                    if (st->kind != JsonVal::Kind::Str) return false;
                    if (st->sval != "VERIFIED") continue; // Skip non-VERIFIED entries
                }
                const JsonVal* num_jv = is_offset ? v.Find("offset") : v.Find("rva");
                if (!num_jv) num_jv = v.Find("value");
                if (!num_jv) num_jv = v.Find("val");
                if (!num_jv && is_offset) num_jv = v.Find("rva");
                if (!num_jv && !is_offset) num_jv = v.Find("offset");
                uint32_t num = 0u;
                if (!num_jv || !ParseJsonU32(*num_jv, num)) return false;
                dst[kv.first] = num;
            } else {
                return false;
            }
        }
        return true;
    };

    const JsonVal* sym_a = active_profile->Find("sym_overrides");
    const JsonVal* sym_b = active_profile->Find("symbol_overrides");
    const JsonVal* sym_c = active_profile->Find("symbols");
    const int sym_aliases = (sym_a ? 1 : 0) + (sym_b ? 1 : 0) + (sym_c ? 1 : 0);
    if (sym_aliases > 1) {
        *this = OverrideTable{};
        return false;
    }
    const JsonVal* sym_jv = sym_a ? sym_a : (sym_b ? sym_b : sym_c);
    if (!parse_kv_map(sym_jv, sym_overrides, false)) {
        *this = OverrideTable{};
        return false;
    }

    const JsonVal* off_a = active_profile->Find("off_overrides");
    const JsonVal* off_b = active_profile->Find("offset_overrides");
    const JsonVal* off_c = active_profile->Find("offsets");
    const int off_aliases = (off_a ? 1 : 0) + (off_b ? 1 : 0) + (off_c ? 1 : 0);
    if (off_aliases > 1) {
        *this = OverrideTable{};
        return false;
    }
    const JsonVal* off_jv = off_a ? off_a : (off_b ? off_b : off_c);
    if (!parse_kv_map(off_jv, off_overrides, true)) {
        *this = OverrideTable{};
        return false;
    }

    if (const JsonVal* dis_jv = active_profile->Find("force_disable_subsystems")) {
        if (dis_jv->kind != JsonVal::Kind::Arr) {
            *this = OverrideTable{};
            return false;
        }
        for (const auto& elem : dis_jv->arr) {
            if (elem.kind != JsonVal::Kind::Str || elem.sval.empty()) {
                *this = OverrideTable{};
                return false;
            }
            force_disable_subsystems.push_back(elem.sval);
        }
    }

    if (const JsonVal* probes_jv = active_profile->Find("anchor_probes")) {
        if (probes_jv->kind != JsonVal::Kind::Arr) {
            *this = OverrideTable{};
            return false;
        }
        for (const auto& elem : probes_jv->arr) {
            if (elem.kind != JsonVal::Kind::Obj) {
                *this = OverrideTable{};
                return false;
            }
            OverrideAnchorProbe probe{};
            const JsonVal* rva_jv = elem.Find("rva");
            const JsonVal* bytes_jv = elem.Find("bytes");
            if (!rva_jv || !bytes_jv || !ParseJsonU32(*rva_jv, probe.rva) || probe.rva == 0u) {
                *this = OverrideTable{};
                return false;
            }
            if (bytes_jv->kind == JsonVal::Kind::Str) {
                if (!ParseHexByteString(bytes_jv->sval, probe.bytes, probe.len)) {
                    *this = OverrideTable{};
                    return false;
                }
            } else if (bytes_jv->kind == JsonVal::Kind::Arr) {
                if (bytes_jv->arr.empty() || bytes_jv->arr.size() > 16u) {
                    *this = OverrideTable{};
                    return false;
                }
                for (const auto& bv : bytes_jv->arr) {
                    uint32_t bnum = 0u;
                    if (!ParseJsonU32(bv, bnum) || bnum > 0xFFu) {
                        *this = OverrideTable{};
                        return false;
                    }
                    probe.bytes[probe.len++] = static_cast<uint8_t>(bnum);
                }
            } else {
                *this = OverrideTable{};
                return false;
            }
            anchor_probes.push_back(probe);
        }
    }

    // Verify all anchor_probes (via POD SEH) and symbol RVA section bounds against PE memory.
    if (verify_pe != nullptr) {
        if (!verify_pe->valid) {
            *this = OverrideTable{};
            return false;
        }
        for (const auto& kv : sym_overrides) {
            if (kv.second != 0u && !IsValidSymbolOverrideSectionRva(*verify_pe, kv.second)) {
                *this = OverrideTable{};
                return false;
            }
        }
        for (const auto& probe : anchor_probes) {
            if (probe.len == 0u || probe.len > 16u) {
                *this = OverrideTable{};
                return false;
            }
            if (!IsRvaInRealSection(*verify_pe, probe.rva, probe.len)) {
                *this = OverrideTable{};
                return false;
            }
            const uint8_t* ptr = verify_pe->RvaToPtr(probe.rva, probe.len);
            uint8_t live_bytes[16]{};
            if (!ptr ||
                !detail::SafeCopyBytesPod(reinterpret_cast<uintptr_t>(ptr), live_bytes, probe.len) ||
                std::memcmp(live_bytes, probe.bytes, probe.len) != 0) {
                *this = OverrideTable{};
                return false;
            }
        }
    }

    uint64_t h = Fnv1a64(&json_size_of_image, sizeof(json_size_of_image));
    h = Fnv1a64(parsed_sha.bytes, 32u, h);

    {
        std::vector<std::pair<std::string, uint32_t>> sorted_syms(sym_overrides.begin(), sym_overrides.end());
        std::sort(sorted_syms.begin(), sorted_syms.end(),
                  [](const auto& a, const auto& b) { return a.first < b.first; });
        const uint8_t tag = 0x01u;
        h = Fnv1a64(&tag, 1u, h);
        for (const auto& kv : sorted_syms) {
            const uint32_t klen = static_cast<uint32_t>(kv.first.size());
            h = Fnv1a64(&klen, sizeof(klen), h);
            h = Fnv1a64(kv.first.data(), kv.first.size(), h);
            h = Fnv1a64(&kv.second, sizeof(kv.second), h);
        }
    }
    {
        std::vector<std::pair<std::string, uint32_t>> sorted_offs(off_overrides.begin(), off_overrides.end());
        std::sort(sorted_offs.begin(), sorted_offs.end(),
                  [](const auto& a, const auto& b) { return a.first < b.first; });
        const uint8_t tag = 0x02u;
        h = Fnv1a64(&tag, 1u, h);
        for (const auto& kv : sorted_offs) {
            const uint32_t klen = static_cast<uint32_t>(kv.first.size());
            h = Fnv1a64(&klen, sizeof(klen), h);
            h = Fnv1a64(kv.first.data(), kv.first.size(), h);
            h = Fnv1a64(&kv.second, sizeof(kv.second), h);
        }
    }
    {
        std::vector<std::string> sorted_dis = force_disable_subsystems;
        std::sort(sorted_dis.begin(), sorted_dis.end());
        const uint8_t tag = 0x03u;
        h = Fnv1a64(&tag, 1u, h);
        for (const auto& s : sorted_dis) {
            const uint32_t slen = static_cast<uint32_t>(s.size());
            h = Fnv1a64(&slen, sizeof(slen), h);
            h = Fnv1a64(s.data(), s.size(), h);
        }
    }
    {
        std::vector<OverrideAnchorProbe> sorted_probes = anchor_probes;
        std::sort(sorted_probes.begin(), sorted_probes.end(),
                  [](const OverrideAnchorProbe& a, const OverrideAnchorProbe& b) {
                      if (a.rva != b.rva) return a.rva < b.rva;
                      if (a.len != b.len) return a.len < b.len;
                      return std::memcmp(a.bytes, b.bytes, a.len) < 0;
                  });
        const uint8_t tag = 0x04u;
        h = Fnv1a64(&tag, 1u, h);
        for (const auto& p : sorted_probes) {
            h = Fnv1a64(&p.rva, sizeof(p.rva), h);
            h = Fnv1a64(&p.len, sizeof(p.len), h);
            h = Fnv1a64(p.bytes, p.len, h);
        }
    }

    override_hash = h;
    matched_pe = true;
    return true;
}

bool OverrideTable::LookupSym(const char* name, uint32_t& out_rva) const noexcept {
    if (!name || !name[0] || sym_overrides.empty()) return false;
    try {
        const auto it = sym_overrides.find(std::string(name));
        if (it == sym_overrides.end()) return false;
        out_rva = it->second;
        return true;
    } catch (...) {
        return false;
    }
}

bool OverrideTable::LookupOff(const char* name, uint32_t& out_val) const noexcept {
    if (!name || !name[0] || off_overrides.empty()) return false;
    try {
        const auto it = off_overrides.find(std::string(name));
        if (it == off_overrides.end()) return false;
        out_val = it->second;
        return true;
    } catch (...) {
        return false;
    }
}

bool OverrideTable::IsSubsystemForceDisabled(const char* name) const noexcept {
    if (!name || !name[0]) return false;
    auto eq_icase = [](const char* a, const char* b) noexcept -> bool {
        while (*a && *b) {
            unsigned char ca = static_cast<unsigned char>(*a++);
            unsigned char cb = static_cast<unsigned char>(*b++);
            if (ca >= 'A' && ca <= 'Z') ca = static_cast<unsigned char>(ca + ('a' - 'A'));
            if (cb >= 'A' && cb <= 'Z') cb = static_cast<unsigned char>(cb + ('a' - 'A'));
            if (ca != cb) return false;
        }
        return *a == '\0' && *b == '\0';
    };
    for (const auto& s : force_disable_subsystems) {
        if (eq_icase(s.c_str(), "all") || eq_icase(s.c_str(), name)) return true;
    }
    return false;
}

bool LoadOverrideTableFromSearchDirs(const PeView& pe,
                                     const wchar_t* filename,
                                     const wchar_t* cache_dir,
                                     const void* addr_in_dll,
                                     bool cache_dir_first,
                                     OverrideTable& out_table,
                                     const wchar_t* optional_pe_file_path,
                                     std::wstring* out_loaded_path) noexcept {
    try {
        out_table = OverrideTable{};
        if (out_loaded_path) out_loaded_path->clear();
        if (!pe.valid || !filename || !filename[0]) return false;

        auto join_candidate = [filename](const wchar_t* dir) -> std::wstring {
            if (!dir || !dir[0]) return {};
            std::wstring path(dir);
            const wchar_t back = path.back();
            if (back != L'\\' && back != L'/') {
                path.push_back(L'\\');
            }
            path += filename;
            return path;
        };

        std::wstring cache_cand = join_candidate(cache_dir);
        std::wstring dll_cand;
        if (addr_in_dll != nullptr) {
            HMODULE self_mod = nullptr;
            if (GetModuleHandleExW(
                    GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                        GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                    reinterpret_cast<LPCWSTR>(addr_in_dll),
                    &self_mod) &&
                self_mod != nullptr) {
                std::wstring mod_path(4096u, L'\0');
                const DWORD n = GetModuleFileNameW(
                    self_mod, mod_path.data(), static_cast<DWORD>(mod_path.size()));
                if (n > 0u && n < mod_path.size()) {
                    mod_path.resize(n);
                    const size_t sl = mod_path.find_last_of(L"\\/");
                    if (sl != std::wstring::npos) {
                        mod_path.resize(sl + 1u);
                        dll_cand = join_candidate(mod_path.c_str());
                    }
                }
            }
        }

        std::vector<std::wstring> candidates;
        candidates.reserve(2u);
        auto append_unique = [&candidates](std::wstring&& p) {
            if (p.empty()) return;
            for (const auto& existing : candidates) {
                if (_wcsicmp(existing.c_str(), p.c_str()) == 0) return;
            }
            candidates.push_back(std::move(p));
        };

        if (cache_dir_first) {
            append_unique(std::move(cache_cand));
            append_unique(std::move(dll_cand));
        } else {
            append_unique(std::move(dll_cand));
            append_unique(std::move(cache_cand));
        }

        std::vector<std::wstring> existing;
        existing.reserve(candidates.size());
        for (auto& cand : candidates) {
            const DWORD attr = GetFileAttributesW(cand.c_str());
            if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) == 0u) {
                existing.push_back(std::move(cand));
            }
        }
        if (existing.empty()) return false;

        const bool has_opt_pe_path =
            (optional_pe_file_path != nullptr && optional_pe_file_path[0] != L'\0');
        bool compute_file_sha = has_opt_pe_path;
        if (!compute_file_sha && pe.base != 0u) {
            HMODULE pe_mod = nullptr;
            if (GetModuleHandleExW(
                    GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                        GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                    reinterpret_cast<LPCWSTR>(pe.base),
                    &pe_mod) &&
                reinterpret_cast<uintptr_t>(pe_mod) == pe.base) {
                compute_file_sha = true;
            }
        }

        PeFingerprint fp{};
        if (!ComputePeFingerprint(
                pe, fp, compute_file_sha, has_opt_pe_path ? optional_pe_file_path : nullptr)) {
            return false;
        }

        for (const auto& cand : existing) {
            if (out_table.LoadFromFile(cand.c_str(), fp, &pe) && out_table.matched_pe) {
                if (out_loaded_path) *out_loaded_path = cand;
                return true;
            }
        }
        out_table = OverrideTable{};
        return false;
    } catch (...) {
        out_table = OverrideTable{};
        if (out_loaded_path) out_loaded_path->clear();
        return false;
    }
}

bool RvaDiskCache::LoadWithAnchors(const DiskCacheConfig& cfg,
                                   const PeFingerprint& fp,
                                   const PeView& pe,
                                   uint64_t table_hash,
                                   uint32_t expected_rva_count,
                                   uint32_t expected_off_count,
                                   uint32_t expected_extra_bytes,
                                   std::vector<uint32_t>& out_rvas,
                                   std::vector<uint32_t>& out_offs,
                                   uint8_t* out_extra_blob) {
    if (!cfg.cache_dir || !cfg.cache_dir[0] || !pe.valid) return false;
    if (fp.size_of_image == 0u || fp.header_sha256.IsZero()) return false;
    if (expected_extra_bytes > 0u && !out_extra_blob) return false;

    static constexpr size_t kCachePathChars = 4096u;
    std::vector<wchar_t> path(kCachePathChars, L'\0');
    BuildCacheFilePathV4(cfg.cache_dir, cfg.file_prefix, fp, path.data(), path.size());

    HANDLE h = CreateFileW(path.data(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;

    LARGE_INTEGER fsz{};
    static constexpr uint64_t kMaxCacheBytes = 64ULL * 1024ULL * 1024ULL;
    if (!GetFileSizeEx(h, &fsz) ||
        static_cast<uint64_t>(fsz.QuadPart) < sizeof(CacheHeaderV4) ||
        static_cast<uint64_t>(fsz.QuadPart) > kMaxCacheBytes) {
        CloseHandle(h);
        return false;
    }

    const size_t total_bytes = static_cast<size_t>(fsz.QuadPart);
    std::vector<uint8_t> buf(total_bytes);
    DWORD got = 0u;
    const BOOL ok = ReadFile(h, buf.data(), static_cast<DWORD>(total_bytes), &got, nullptr);
    CloseHandle(h);
    if (!ok || static_cast<size_t>(got) != total_bytes) return false;

    CacheHeaderV4 hdr{};
    std::memcpy(&hdr, buf.data(), sizeof(hdr));
    const uint32_t expected_ver = (cfg.format_version >= kFormatVersionV4) ? cfg.format_version : kFormatVersionV4;

    if (hdr.magic != cfg.magic || hdr.version != expected_ver ||
        hdr.pe_timestamp != fp.time_date_stamp ||
        hdr.pe_size_of_image != fp.size_of_image ||
        hdr.pe_checksum != fp.checksum ||
        std::memcmp(hdr.header_sha256, fp.header_sha256.bytes, 32u) != 0 ||
        hdr.table_hash != table_hash ||
        hdr.rva_count != expected_rva_count ||
        hdr.off_count != expected_off_count ||
        hdr.extra_bytes != expected_extra_bytes ||
        hdr.anchor_count == 0u ||
        hdr.anchor_count > 4096u) {
        return false;
    }

    const uint64_t expected_bytes =
        sizeof(CacheHeaderV4) +
        (static_cast<uint64_t>(expected_rva_count) + expected_off_count) * sizeof(uint32_t) +
        static_cast<uint64_t>(expected_extra_bytes) +
        static_cast<uint64_t>(hdr.anchor_count) * sizeof(CacheAnchorDisk);
    if (static_cast<uint64_t>(total_bytes) != expected_bytes) return false;

    constexpr size_t kCrcStart = offsetof(CacheHeaderV4, pe_timestamp);
    if (Crc32(buf.data() + kCrcStart, total_bytes - kCrcStart) != hdr.crc32) return false;

    const uint8_t* payload = buf.data() + sizeof(CacheHeaderV4);
    const size_t rva_bytes = static_cast<size_t>(expected_rva_count) * sizeof(uint32_t);
    const size_t off_bytes = static_cast<size_t>(expected_off_count) * sizeof(uint32_t);
    const uint8_t* anchor_ptr = payload + rva_bytes + off_bytes + expected_extra_bytes;

    // Validate all cached RVAs are 0 or < pe.size_of_image before touching outputs.
    for (uint32_t i = 0u; i < expected_rva_count; ++i) {
        uint32_t rva_val = 0u;
        std::memcpy(&rva_val, payload + static_cast<size_t>(i) * sizeof(uint32_t), sizeof(rva_val));
        if (rva_val != 0u && rva_val >= pe.size_of_image) return false;
    }

    // Verify ALL stored anchor probes lie in a real section and match via POD SEH before touching outputs.
    for (uint32_t i = 0u; i < hdr.anchor_count; ++i) {
        CacheAnchorDisk a{};
        std::memcpy(&a, anchor_ptr + static_cast<size_t>(i) * sizeof(CacheAnchorDisk), sizeof(a));
        if (a.len == 0u || a.len > 16u) return false;
        if (!IsRvaInRealSection(pe, a.rva, a.len)) return false;
        const uint8_t* mem = pe.RvaToPtr(a.rva, a.len);
        uint8_t live_bytes[16]{};
        if (!mem ||
            !detail::SafeCopyBytesPod(reinterpret_cast<uintptr_t>(mem), live_bytes, a.len) ||
            std::memcmp(live_bytes, a.bytes, a.len) != 0) {
            return false;
        }
    }

    out_rvas.resize(expected_rva_count);
    out_offs.resize(expected_off_count);
    if (expected_rva_count > 0u) {
        std::memcpy(out_rvas.data(), payload, rva_bytes);
    }
    if (expected_off_count > 0u) {
        std::memcpy(out_offs.data(), payload + rva_bytes, off_bytes);
    }
    if (expected_extra_bytes > 0u) {
        std::memcpy(out_extra_blob, payload + rva_bytes + off_bytes, expected_extra_bytes);
    }
    return true;
}

bool RvaDiskCache::SaveWithAnchors(const DiskCacheConfig& cfg,
                                   const PeFingerprint& fp,
                                   uint64_t table_hash,
                                   const std::vector<uint32_t>& rvas,
                                   const std::vector<uint32_t>& offs,
                                   const uint8_t* extra_blob,
                                   uint32_t extra_bytes,
                                   const std::vector<CacheAnchorCheck>& anchors) {
    if (!cfg.cache_dir || !cfg.cache_dir[0]) return false;
    if (fp.size_of_image == 0u || fp.header_sha256.IsZero()) return false;
    if (extra_bytes > 0u && !extra_blob) return false;
    if (anchors.empty() || anchors.size() > 4096u) return false;
    if (rvas.size() > 0xFFFFFFFFu || offs.size() > 0xFFFFFFFFu) return false;

    static constexpr uint64_t kMaxCacheBytes = 64ULL * 1024ULL * 1024ULL;
    const uint64_t rva_bytes_64 = static_cast<uint64_t>(rvas.size()) * sizeof(uint32_t);
    const uint64_t off_bytes_64 = static_cast<uint64_t>(offs.size()) * sizeof(uint32_t);
    const uint64_t extra_bytes_64 = static_cast<uint64_t>(extra_bytes);
    const uint64_t anchor_bytes_64 = static_cast<uint64_t>(anchors.size()) * sizeof(CacheAnchorDisk);
    if (rva_bytes_64 > kMaxCacheBytes ||
        off_bytes_64 > kMaxCacheBytes ||
        extra_bytes_64 > kMaxCacheBytes ||
        anchor_bytes_64 > kMaxCacheBytes) {
        return false;
    }
    const uint64_t total_bytes_64 =
        static_cast<uint64_t>(sizeof(CacheHeaderV4)) +
        rva_bytes_64 + off_bytes_64 + extra_bytes_64 + anchor_bytes_64;
    if (total_bytes_64 > kMaxCacheBytes) return false;

    for (const auto& a : anchors) {
        if (a.len == 0u || a.len > 16u) return false;
    }

    static constexpr size_t kCachePathChars = 4096u;
    std::vector<wchar_t> final_path(kCachePathChars, L'\0');
    std::vector<wchar_t> tmp_path(kCachePathChars, L'\0');
    BuildCacheFilePathV4(cfg.cache_dir, cfg.file_prefix, fp, final_path.data(), final_path.size());
    _snwprintf_s(tmp_path.data(), tmp_path.size(), _TRUNCATE, L"%s.%lu.%lu.tmp",
                 final_path.data(),
                 static_cast<unsigned long>(GetCurrentProcessId()),
                 static_cast<unsigned long>(GetCurrentThreadId()));

    const size_t rva_bytes = static_cast<size_t>(rva_bytes_64);
    const size_t off_bytes = static_cast<size_t>(off_bytes_64);
    const size_t total_bytes = static_cast<size_t>(total_bytes_64);

    std::vector<uint8_t> buf(total_bytes, 0u);
    uint8_t* payload = buf.data() + sizeof(CacheHeaderV4);
    if (!rvas.empty()) std::memcpy(payload, rvas.data(), rva_bytes);
    if (!offs.empty()) std::memcpy(payload + rva_bytes, offs.data(), off_bytes);
    if (extra_bytes > 0u) {
        std::memcpy(payload + rva_bytes + off_bytes, extra_blob, extra_bytes);
    }
    uint8_t* anchor_dst = payload + rva_bytes + off_bytes + extra_bytes;
    for (size_t i = 0; i < anchors.size(); ++i) {
        CacheAnchorDisk disk{};
        disk.rva = anchors[i].rva;
        disk.len = anchors[i].len;
        std::memcpy(disk.bytes, anchors[i].bytes, anchors[i].len);
        std::memcpy(anchor_dst + i * sizeof(CacheAnchorDisk), &disk, sizeof(disk));
    }

    CacheHeaderV4 hdr{};
    hdr.magic = cfg.magic;
    hdr.version = (cfg.format_version >= kFormatVersionV4) ? cfg.format_version : kFormatVersionV4;
    hdr.pe_timestamp = fp.time_date_stamp;
    hdr.pe_size_of_image = fp.size_of_image;
    hdr.pe_checksum = fp.checksum;
    std::memcpy(hdr.header_sha256, fp.header_sha256.bytes, 32u);
    hdr.table_hash = table_hash;
    hdr.rva_count = static_cast<uint32_t>(rvas.size());
    hdr.off_count = static_cast<uint32_t>(offs.size());
    hdr.extra_bytes = extra_bytes;
    hdr.anchor_count = static_cast<uint32_t>(anchors.size());
    std::memcpy(buf.data(), &hdr, sizeof(hdr));

    constexpr size_t kCrcStart = offsetof(CacheHeaderV4, pe_timestamp);
    hdr.crc32 = Crc32(buf.data() + kCrcStart, buf.size() - kCrcStart);
    std::memcpy(buf.data() + offsetof(CacheHeaderV4, crc32), &hdr.crc32, sizeof(hdr.crc32));

    HANDLE h = CreateFileW(tmp_path.data(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0u;
    const BOOL ok = WriteFile(h, buf.data(), static_cast<DWORD>(buf.size()), &written, nullptr);
    CloseHandle(h);
    if (!ok || static_cast<size_t>(written) != buf.size()) {
        DeleteFileW(tmp_path.data());
        return false;
    }
    if (!MoveFileExW(tmp_path.data(), final_path.data(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DeleteFileW(tmp_path.data());
        return false;
    }
    return true;
}

} // namespace sig_engine
