#pragma once
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include "sig_engine.h"
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <thread>

namespace sig_engine {
namespace detail {

// POD-only SEH helper (no C++ objects with destructors allowed in __try).
inline bool SafeCopyBytesPod(uintptr_t src, void* dst, size_t len) noexcept {
    if (!src || !dst || len == 0u) return false;
    __try {
        std::memcpy(dst, reinterpret_cast<const void*>(src), len);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

inline uint32_t HashU32Mix(uint32_t x) noexcept {
    x ^= x >> 16;
    x *= 0x85EBCA6Bu;
    x ^= x >> 13;
    x *= 0xC2B2AE35u;
    x ^= x >> 16;
    return x;
}

inline unsigned CalcWorkerCount(const PeView& pe, size_t max_chunks, unsigned max_cap = 16u) noexcept {
    if (!pe.allow_parallel || max_chunks <= 1u || max_cap <= 1u) return 1u;
    unsigned hw = std::thread::hardware_concurrency();
    if (hw == 0u) hw = 4u;
    if (hw > max_cap) hw = max_cap;
    if (max_chunks < static_cast<size_t>(hw)) {
        hw = static_cast<unsigned>(max_chunks);
    }
    return (hw == 0u) ? 1u : hw;
}

} // namespace detail
} // namespace sig_engine
