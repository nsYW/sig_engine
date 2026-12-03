#pragma once
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace sig_x64 {

struct InsnInfo {
    uint8_t len                 = 0;
    uint8_t opcode_off          = 0;
    uint8_t modrm_off           = 0;
    uint8_t disp_off            = 0;
    uint8_t disp_size           = 0;
    uint8_t imm_off             = 0;
    uint8_t imm_size            = 0;
    uint8_t base_reg            = 0xFF;
    bool    has_rip_rel         = false;
    bool    is_branch_or_call   = false;
    bool    is_direct_call_rel32 = false;
    bool    is_direct_jmp_rel32  = false;
    int32_t disp32              = 0;
    int32_t rel32               = 0;
};

inline int32_t ReadS32(const uint8_t* p) {
    int32_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

namespace detail {

inline bool Opcode1HasModrm(uint8_t op) {
    if (op < 0x40) return (op & 7) < 4;
    if (op == 0x63 || op == 0x69 || op == 0x6B) return true;
    if (op >= 0x80 && op <= 0x8F) return true;
    if (op == 0xC0 || op == 0xC1 || op == 0xC6 || op == 0xC7) return true;
    if (op >= 0xD0 && op <= 0xD3) return true;
    if (op >= 0xD8 && op <= 0xDF) return true;
    if (op == 0xF6 || op == 0xF7 || op == 0xFE || op == 0xFF) return true;
    return false;
}

inline bool Opcode0FHasModrm(uint8_t op) {
    if (op >= 0x80 && op <= 0x8F) return false;
    if (op >= 0xC8 && op <= 0xCF) return false;
    if (op >= 0x30 && op <= 0x37) return false;
    switch (op) {
        case 0x05: case 0x07: case 0x08: case 0x09: case 0x0B:
        case 0x77: case 0xA0: case 0xA1: case 0xA2:
        case 0xA8: case 0xA9: case 0xAA:
            return false;
        default:
            return true;
    }
}

inline bool Opcode0FHasImm8(uint8_t op) {
    switch (op) {
        case 0x70: case 0x71: case 0x72: case 0x73:
        case 0xA4: case 0xAC: case 0xBA:
        case 0xC2: case 0xC4: case 0xC5: case 0xC6:
            return true;
        default:
            return false;
    }
}

}

inline InsnInfo DecodeInsn(const uint8_t* code, size_t max_len) {
    InsnInfo out{};
    if (!code || max_len == 0) return out;
    const size_t lim = (max_len > 15) ? 15 : max_len;

    size_t pos = 0;
    bool has_66 = false;
    bool has_67 = false;
    uint8_t rex = 0;

    while (pos < lim) {
        const uint8_t b = code[pos];
        if (b == 0x66) { has_66 = true; ++pos; }
        else if (b == 0x67) { has_67 = true; ++pos; }
        else if (b == 0xF0 || b == 0xF2 || b == 0xF3 ||
                 b == 0x26 || b == 0x2E || b == 0x36 || b == 0x3E ||
                 b == 0x64 || b == 0x65) {
            ++pos;
        } else {
            break;
        }
    }

    if (pos < lim && (code[pos] & 0xF0) == 0x40) {
        rex = code[pos++];
    }
    if (pos >= lim) return out;

    uint8_t map = 0;
    bool is_vex_or_evex = false;
    bool rex_w = (rex & 0x08) != 0;
    bool rex_b = (rex & 0x01) != 0;

    if (rex == 0 && code[pos] == 0xC5) {
        if (pos + 2 >= lim) return out;
        is_vex_or_evex = true;
        map = 1;
        pos += 2;
    } else if (rex == 0 && code[pos] == 0xC4) {
        if (pos + 3 >= lim) return out;
        is_vex_or_evex = true;
        map = code[pos + 1] & 0x1F;
        rex_b = (code[pos + 1] & 0x20) == 0;
        rex_w = (code[pos + 2] & 0x80) != 0;
        pos += 3;
    } else if (rex == 0 && code[pos] == 0x62) {
        if (pos + 4 >= lim) return out;
        is_vex_or_evex = true;
        map = code[pos + 1] & 0x07;
        rex_b = (code[pos + 1] & 0x20) == 0;
        rex_w = (code[pos + 2] & 0x80) != 0;
        pos += 4;
    }

    if (pos >= lim) return out;

    if (!is_vex_or_evex && code[pos] == 0x0F) {
        ++pos;
        if (pos >= lim) return out;
        if (code[pos] == 0x38) {
            map = 2;
            ++pos;
        } else if (code[pos] == 0x3A) {
            map = 3;
            ++pos;
        } else {
            map = 1;
        }
        if (pos >= lim) return out;
    }

    out.opcode_off = static_cast<uint8_t>(pos);
    const uint8_t op = code[pos++];

    bool has_modrm = false;
    uint8_t imm_sz = 0;

    if (is_vex_or_evex) {
        if (map < 1 || map > 3) return out;
        has_modrm = !(map == 1 && op == 0x77);
        if (map == 3 || (map == 1 && detail::Opcode0FHasImm8(op))) imm_sz = 1;
    } else if (map == 0) {
        has_modrm = detail::Opcode1HasModrm(op);
        if (op == 0xE8) {
            out.is_branch_or_call = true;
            out.is_direct_call_rel32 = true;
            imm_sz = 4;
        } else if (op == 0xE9) {
            out.is_branch_or_call = true;
            out.is_direct_jmp_rel32 = true;
            imm_sz = 4;
        } else if ((op >= 0x70 && op <= 0x7F) || (op >= 0xE0 && op <= 0xE3) || op == 0xEB) {
            out.is_branch_or_call = true;
            imm_sz = 1;
        } else if (op == 0xC2 || op == 0xCA) {
            out.is_branch_or_call = true;
            imm_sz = 2;
        } else if (op == 0xC3 || op == 0xCB || op == 0xCC || op == 0xCF) {
            out.is_branch_or_call = true;
        } else if (op == 0xC8) {
            imm_sz = 3;
        } else if (op >= 0xA0 && op <= 0xA3) {
            imm_sz = has_67 ? 4 : 8;
        } else if (op >= 0xB8 && op <= 0xBF) {
            imm_sz = rex_w ? 8 : (has_66 ? 2 : 4);
        } else if (op == 0xCD) {
            out.is_branch_or_call = true;
            imm_sz = 1;
        } else if ((op >= 0xB0 && op <= 0xB7) || op == 0x6A || op == 0x6B ||
                   op == 0x80 || op == 0x83 || op == 0xA8 || op == 0xC0 ||
                   op == 0xC1 || op == 0xC6 || op == 0xD4 ||
                   op == 0xD5 || (op >= 0xE4 && op <= 0xE7) ||
                   (op < 0x40 && (op & 7) == 4)) {
            imm_sz = 1;
        } else if (op == 0x68 || op == 0x69 || op == 0x81 || op == 0xA9 || op == 0xC7 ||
                   (op < 0x40 && (op & 7) == 5)) {
            imm_sz = (has_66 && !rex_w) ? 2 : 4;
        }
    } else if (map == 1) {
        has_modrm = detail::Opcode0FHasModrm(op);
        if (op >= 0x80 && op <= 0x8F) {
            out.is_branch_or_call = true;
            imm_sz = 4;
        } else if (op == 0x0B) {
            out.is_branch_or_call = true;
        } else if (detail::Opcode0FHasImm8(op)) {
            imm_sz = 1;
        }
    } else if (map == 2) {
        has_modrm = true;
    } else if (map == 3) {
        has_modrm = true;
        imm_sz = 1;
    } else {
        return out;
    }

    if (has_modrm) {
        if (pos >= lim) return out;
        out.modrm_off = static_cast<uint8_t>(pos);
        const uint8_t modrm = code[pos++];
        const uint8_t mod = (modrm >> 6) & 3;
        const uint8_t reg = (modrm >> 3) & 7;
        const uint8_t rm  = modrm & 7;

        if (!is_vex_or_evex && map == 0) {
            if (op == 0xF6 && reg <= 1) imm_sz = 1;
            else if (op == 0xF7 && reg <= 1) imm_sz = (has_66 && !rex_w) ? 2 : 4;
            else if (op == 0xFF && (reg == 2 || reg == 3 || reg == 4 || reg == 5)) {
                out.is_branch_or_call = true;
            }
        }

        if (mod != 3) {
            if (rm == 4) {
                if (pos >= lim) return out;
                const uint8_t sib = code[pos++];
                const uint8_t sbase = sib & 7;
                if (mod == 0 && sbase == 5) {
                    out.disp_size = 4;
                    out.base_reg = 0xFF;
                } else {
                    out.base_reg = static_cast<uint8_t>(sbase | (rex_b ? 8 : 0));
                    if (mod == 1) out.disp_size = 1;
                    else if (mod == 2) out.disp_size = 4;
                }
            } else if (mod == 0 && rm == 5) {
                out.has_rip_rel = true;
                out.disp_size = 4;
                out.base_reg = 0xFF;
            } else {
                out.base_reg = static_cast<uint8_t>(rm | (rex_b ? 8 : 0));
                if (mod == 1) out.disp_size = 1;
                else if (mod == 2) out.disp_size = 4;
            }

            if (out.disp_size > 0) {
                if (pos + out.disp_size > lim) return out;
                out.disp_off = static_cast<uint8_t>(pos);
                if (out.disp_size == 1) {
                    out.disp32 = static_cast<int8_t>(code[pos]);
                } else {
                    out.disp32 = ReadS32(code + pos);
                }
                pos += out.disp_size;
            }
        }
    }

    if (imm_sz > 0) {
        if (pos + imm_sz > lim) return out;
        out.imm_off = static_cast<uint8_t>(pos);
        out.imm_size = imm_sz;
        if (imm_sz == 4 && out.is_branch_or_call) {
            out.rel32 = ReadS32(code + pos);
        }
        pos += imm_sz;
    }

    out.len = static_cast<uint8_t>(pos);
    return out;
}

inline size_t AutoComputeNearLen(const uint8_t* code, size_t max_len, size_t min_bytes = 5) {
    if (!code || max_len < min_bytes || min_bytes == 0) return 0;
    size_t cur = 0;
    while (cur < min_bytes) {
        if (cur >= max_len || cur >= 24) return 0;
        const InsnInfo ins = DecodeInsn(code + cur, max_len - cur);
        if (ins.len == 0 || ins.has_rip_rel || ins.is_branch_or_call) return 0;
        cur += ins.len;
    }
    return (cur <= 24) ? cur : 0;
}

inline size_t AutoComputeRelocatableLen(const uint8_t* code, size_t max_len, size_t min_bytes = 5) {
    if (!code || max_len < min_bytes || min_bytes == 0) return 0;
    size_t cur = 0;
    while (cur < min_bytes) {
        if (cur >= max_len || cur >= 28) return 0;
        const InsnInfo ins = DecodeInsn(code + cur, max_len - cur);
        if (ins.len == 0) return 0;
        if (ins.is_branch_or_call && !ins.is_direct_call_rel32 && !ins.is_direct_jmp_rel32) {
            return 0;
        }
        cur += ins.len;
    }
    return (cur <= 28) ? cur : 0;
}

inline size_t ComputeAlignedPrologueLen(const uint8_t* code, size_t max_len, size_t want_len) {
    if (!code || max_len == 0 || want_len == 0) return 0;
    const size_t cap = (max_len < 24) ? max_len : 24;
    size_t cur = 0;
    while (cur < want_len && cur < cap) {
        const InsnInfo ins = DecodeInsn(code + cur, max_len - cur);
        if (ins.len == 0) break;
        if (cur + ins.len > 24) break;
        cur += ins.len;
    }
    return cur;
}

inline bool ExtractRipRelTarget(const uint8_t* insn, size_t max_len, uint32_t insn_rva, uint32_t& out_target_rva) {
    const InsnInfo ins = DecodeInsn(insn, max_len);
    if (ins.len == 0 || !ins.has_rip_rel || ins.disp_size != 4) return false;
    const int64_t tgt = static_cast<int64_t>(insn_rva) + ins.len + ins.disp32;
    if (tgt < 0 || tgt > 0xFFFFFFFFLL) return false;
    out_target_rva = static_cast<uint32_t>(tgt);
    return true;
}

inline bool ExtractCallRel32Target(const uint8_t* insn, size_t max_len, uint32_t insn_rva, uint32_t& out_target_rva) {
    const InsnInfo ins = DecodeInsn(insn, max_len);
    if (ins.len == 0 || !ins.is_direct_call_rel32) return false;
    const int64_t tgt = static_cast<int64_t>(insn_rva) + ins.len + ins.rel32;
    if (tgt < 0 || tgt > 0xFFFFFFFFLL) return false;
    out_target_rva = static_cast<uint32_t>(tgt);
    return true;
}

inline bool ExtractMemDisp(const uint8_t* insn, size_t max_len, uint32_t& out_disp) {
    const InsnInfo ins = DecodeInsn(insn, max_len);
    if (ins.len == 0 || ins.modrm_off == 0 || ins.has_rip_rel || ins.disp_size == 0) return false;
    if (ins.disp32 < 0) return false;
    out_disp = static_cast<uint32_t>(ins.disp32);
    return true;
}

}
