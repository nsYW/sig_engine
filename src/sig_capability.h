#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>

namespace sig_engine {

// Cross-game engine optimization / instrumentation capability tags.
// Matches Engine 6 (`sig_forge`) YAML target `capability` contract values.
enum class EngineCapability : uint32_t {
    None              = 0u, // Generic / untagged anchor
    SaveParallelShard = 1u, // ParallelSaveArena / AsyncCommitSpool
    AiExactPrune      = 2u, // WitnessCache / IntervalBoundPruner / EpochReadSnapshot
    VfsAssetMeta      = 3u, // AssetMetaCache / LocDedupIndex
    GfxUploadCoalesce = 4u, // GfxUploadCoalescer / FrameGovernor v2
    SimCore           = 5u, // Core deterministic simulation hooks
    ScriptJit         = 6u, // Trigger/effect/modifier bytecode & JIT hooks
    MpTransfer        = 7u, // Multiplayer transfer / sync / checksum hooks
};

inline constexpr size_t kEngineCapabilityCount = 8u;

// Determinism & multiplayer safety classification for an anchor contract.
// Matches Engine 6 (`sig_forge`) YAML target `determinism_proof` values.
enum class DeterminismProof : uint8_t {
    BitExact                 = 0u, // Bit-for-bit identical simulation state & checksum
    IoOnlyChecksumNeutral    = 1u, // Pure I/O / serialization path; checksum-neutral
    VisualOnlyRenderIsolated = 2u, // Render/UI/GPU-only path; never touches simulation state
    SinglePlayerOnly         = 3u, // Permitted only in single-player; MUST have mp_safe == false
};

inline constexpr bool IsValidCapability(EngineCapability cap) noexcept {
    return static_cast<uint32_t>(cap) < static_cast<uint32_t>(kEngineCapabilityCount);
}

inline constexpr bool IsValidDeterminismProof(DeterminismProof proof) noexcept {
    return static_cast<uint8_t>(proof) <= static_cast<uint8_t>(DeterminismProof::SinglePlayerOnly);
}

inline constexpr size_t CapabilityIndex(EngineCapability cap) noexcept {
    return IsValidCapability(cap) ? static_cast<size_t>(cap) : 0u;
}

inline constexpr uint32_t CapabilityBit(EngineCapability cap) noexcept {
    if (!IsValidCapability(cap) || cap == EngineCapability::None) return 0u;
    return 1u << static_cast<uint32_t>(cap);
}

inline constexpr const char* EngineCapabilityName(EngineCapability cap) noexcept {
    switch (cap) {
        case EngineCapability::None:              return "generic";
        case EngineCapability::SaveParallelShard: return "save_parallel_shard";
        case EngineCapability::AiExactPrune:      return "ai_exact_prune";
        case EngineCapability::VfsAssetMeta:      return "vfs_asset_meta";
        case EngineCapability::GfxUploadCoalesce: return "gfx_upload_coalesce";
        case EngineCapability::SimCore:           return "sim_core";
        case EngineCapability::ScriptJit:         return "script_jit";
        case EngineCapability::MpTransfer:        return "mp_transfer";
        default:                                  return "unknown";
    }
}

inline constexpr bool ParseEngineCapability(std::string_view name, EngineCapability& out) noexcept {
    if (name == "generic" || name == "none") {
        out = EngineCapability::None;
        return true;
    }
    if (name == "save_parallel_shard") {
        out = EngineCapability::SaveParallelShard;
        return true;
    }
    if (name == "ai_exact_prune") {
        out = EngineCapability::AiExactPrune;
        return true;
    }
    if (name == "vfs_asset_meta") {
        out = EngineCapability::VfsAssetMeta;
        return true;
    }
    if (name == "gfx_upload_coalesce") {
        out = EngineCapability::GfxUploadCoalesce;
        return true;
    }
    if (name == "sim_core") {
        out = EngineCapability::SimCore;
        return true;
    }
    if (name == "script_jit") {
        out = EngineCapability::ScriptJit;
        return true;
    }
    if (name == "mp_transfer") {
        out = EngineCapability::MpTransfer;
        return true;
    }
    return false;
}

inline constexpr bool ParseEngineCapability(const char* name, EngineCapability& out) noexcept {
    if (name == nullptr) return false;
    return ParseEngineCapability(std::string_view{name}, out);
}

inline constexpr const char* DeterminismProofName(DeterminismProof proof) noexcept {
    switch (proof) {
        case DeterminismProof::BitExact:                 return "bit_exact";
        case DeterminismProof::IoOnlyChecksumNeutral:    return "io_only";
        case DeterminismProof::VisualOnlyRenderIsolated: return "visual_only";
        case DeterminismProof::SinglePlayerOnly:         return "sp_only";
        default:                                         return "unknown";
    }
}

inline constexpr bool ParseDeterminismProof(std::string_view name, DeterminismProof& out) noexcept {
    if (name == "bit_exact") {
        out = DeterminismProof::BitExact;
        return true;
    }
    if (name == "io_only" || name == "io_only_checksum_neutral") {
        out = DeterminismProof::IoOnlyChecksumNeutral;
        return true;
    }
    if (name == "visual_only" || name == "visual_only_render_isolated") {
        out = DeterminismProof::VisualOnlyRenderIsolated;
        return true;
    }
    if (name == "sp_only" || name == "single_player_only") {
        out = DeterminismProof::SinglePlayerOnly;
        return true;
    }
    return false;
}

inline constexpr bool ParseDeterminismProof(const char* name, DeterminismProof& out) noexcept {
    if (name == nullptr) return false;
    return ParseDeterminismProof(std::string_view{name}, out);
}

// Declarative per-anchor capability and determinism contract.
struct AnchorContract {
    const char*      name            = nullptr;
    EngineCapability capability      = EngineCapability::None;
    DeterminismProof proof           = DeterminismProof::BitExact;
    bool             mp_safe         = true;
    bool             ironman_safe    = true;
    bool             optional_anchor = false;

    constexpr bool HasName() const noexcept {
        return name != nullptr && name[0] != '\0';
    }

    // Verifies contract-level invariants:
    //   1. Known EngineCapability and DeterminismProof enumerants.
    //   2. SinglePlayerOnly proof MUST declare mp_safe == false.
    constexpr bool IsValid() const noexcept {
        if (!IsValidCapability(capability) || !IsValidDeterminismProof(proof)) {
            return false;
        }
        if (proof == DeterminismProof::SinglePlayerOnly && mp_safe) {
            return false;
        }
        return true;
    }

    // Effective MP safety (fail-closed if proof is SinglePlayerOnly or invalid).
    constexpr bool IsEffectiveMpSafe() const noexcept {
        return IsValid() && mp_safe && proof != DeterminismProof::SinglePlayerOnly;
    }

    // Effective Ironman safety (fail-closed if contract itself is invalid).
    constexpr bool IsEffectiveIronmanSafe() const noexcept {
        return IsValid() && ironman_safe;
    }
};

// Per-capability anchor resolution & safety rollup.
struct CapabilityBucket {
    EngineCapability capability             = EngineCapability::None;
    uint32_t         total_anchors          = 0u;
    uint32_t         required_anchors       = 0u;
    uint32_t         optional_anchors       = 0u;
    uint32_t         resolved_anchors       = 0u;
    uint32_t         resolved_required      = 0u;
    uint32_t         missing_required       = 0u;
    uint32_t         missing_optional       = 0u;
    uint32_t         mp_unsafe_anchors      = 0u;
    uint32_t         ironman_unsafe_anchors = 0u;
    uint32_t         invariant_violations   = 0u;
    bool             mp_safe                = true;
    bool             ironman_safe           = true;

    constexpr bool HasContracts() const noexcept {
        return total_anchors > 0u;
    }

    // True iff at least one anchor is registered and resolved, all required
    // anchors resolved, and no contract invariant violations occurred.
    constexpr bool IsAvailable() const noexcept {
        return total_anchors > 0u && resolved_anchors > 0u &&
               missing_required == 0u && invariant_violations == 0u;
    }

    constexpr bool IsMpReady() const noexcept {
        return IsAvailable() && mp_safe;
    }

    constexpr bool IsIronmanReady() const noexcept {
        return IsAvailable() && ironman_safe;
    }
};

// Zero-allocation, Loader-Lock-safe summary of anchor resolution and MP/Ironman invariants
// across all EngineCapability buckets.
struct CapabilityAuditSummary {
    std::array<CapabilityBucket, kEngineCapabilityCount> buckets{};
    uint32_t total_anchors          = 0u;
    uint32_t resolved_anchors       = 0u;
    uint32_t missing_required       = 0u;
    uint32_t missing_optional       = 0u;
    uint32_t mp_unsafe_anchors      = 0u;
    uint32_t ironman_unsafe_anchors = 0u;
    uint32_t invariant_violations   = 0u;
    uint32_t available_cap_mask     = 0u;
    uint32_t mp_ready_cap_mask      = 0u;
    uint32_t ironman_ready_cap_mask = 0u;
    bool     all_contracts_valid    = true;
    bool     all_mp_safe            = true;
    bool     all_ironman_safe       = true;

    constexpr CapabilityAuditSummary() noexcept {
        for (size_t i = 0; i < kEngineCapabilityCount; ++i) {
            buckets[i].capability = static_cast<EngineCapability>(i);
        }
    }

    constexpr void Record(const AnchorContract& contract, bool resolved) noexcept {
        if (!IsValidCapability(contract.capability)) {
            ++invariant_violations;
            all_contracts_valid = false;
            all_mp_safe         = false;
            all_ironman_safe    = false;
            return;
        }

        const size_t idx = CapabilityIndex(contract.capability);
        CapabilityBucket& b = buckets[idx];

        ++b.total_anchors;
        ++total_anchors;

        if (contract.optional_anchor) {
            ++b.optional_anchors;
        } else {
            ++b.required_anchors;
        }

        if (resolved) {
            ++b.resolved_anchors;
            ++resolved_anchors;
            if (!contract.optional_anchor) {
                ++b.resolved_required;
            }
        } else {
            if (contract.optional_anchor) {
                ++b.missing_optional;
                ++missing_optional;
            } else {
                ++b.missing_required;
                ++missing_required;
            }
        }

        const bool valid = contract.IsValid();
        if (!valid) {
            ++b.invariant_violations;
            ++invariant_violations;
            all_contracts_valid = false;
        }

        if (!contract.IsEffectiveMpSafe()) {
            ++b.mp_unsafe_anchors;
            ++mp_unsafe_anchors;
            b.mp_safe = false;
            all_mp_safe = false;
        }

        if (!contract.IsEffectiveIronmanSafe()) {
            ++b.ironman_unsafe_anchors;
            ++ironman_unsafe_anchors;
            b.ironman_safe = false;
            all_ironman_safe = false;
        }

        RefreshMasks(idx);
    }

    constexpr const CapabilityBucket& Bucket(EngineCapability cap) const noexcept {
        return buckets[CapabilityIndex(cap)];
    }

    constexpr bool IsCapabilityAvailable(EngineCapability cap) const noexcept {
        return IsValidCapability(cap) && buckets[CapabilityIndex(cap)].IsAvailable();
    }

    constexpr bool IsCapabilityMpReady(EngineCapability cap) const noexcept {
        return IsValidCapability(cap) && buckets[CapabilityIndex(cap)].IsMpReady();
    }

    constexpr bool IsCapabilityIronmanReady(EngineCapability cap) const noexcept {
        return IsValidCapability(cap) && buckets[CapabilityIndex(cap)].IsIronmanReady();
    }

    constexpr bool IsAllRequiredResolved() const noexcept {
        return total_anchors > 0u && missing_required == 0u && all_contracts_valid;
    }

    static constexpr CapabilityAuditSummary Audit(const AnchorContract* contracts,
                                                  const bool* resolved_flags,
                                                  size_t count) noexcept {
        CapabilityAuditSummary summary{};
        if (count == 0u) return summary;
        if (contracts == nullptr) {
            summary.invariant_violations = 1u;
            summary.all_contracts_valid  = false;
            summary.all_mp_safe          = false;
            summary.all_ironman_safe     = false;
            return summary;
        }
        for (size_t i = 0; i < count; ++i) {
            const bool resolved = (resolved_flags != nullptr) && resolved_flags[i];
            summary.Record(contracts[i], resolved);
        }
        return summary;
    }

    static constexpr CapabilityAuditSummary AuditFromRvas(const AnchorContract* contracts,
                                                          const uint32_t* resolved_rvas,
                                                          size_t count) noexcept {
        CapabilityAuditSummary summary{};
        if (count == 0u) return summary;
        if (contracts == nullptr) {
            summary.invariant_violations = 1u;
            summary.all_contracts_valid  = false;
            summary.all_mp_safe          = false;
            summary.all_ironman_safe     = false;
            return summary;
        }
        for (size_t i = 0; i < count; ++i) {
            const bool resolved = (resolved_rvas != nullptr) && (resolved_rvas[i] != 0u);
            summary.Record(contracts[i], resolved);
        }
        return summary;
    }

private:
    constexpr void RefreshMasks(size_t idx) noexcept {
        if (idx == 0u || idx >= kEngineCapabilityCount) return;
        const uint32_t bit = 1u << static_cast<uint32_t>(idx);
        const CapabilityBucket& b = buckets[idx];
        if (b.IsAvailable()) {
            available_cap_mask |= bit;
        } else {
            available_cap_mask &= ~bit;
        }
        if (b.IsMpReady()) {
            mp_ready_cap_mask |= bit;
        } else {
            mp_ready_cap_mask &= ~bit;
        }
        if (b.IsIronmanReady()) {
            ironman_ready_cap_mask |= bit;
        } else {
            ironman_ready_cap_mask &= ~bit;
        }
    }
};

} // namespace sig_engine
