#include "sig_engine.h"
#include "body_contract.h"
#include <cstdio>

static bool CheckContractPolicies() {
    using namespace sig_engine;
    using R = ContractResult;
    using P = ContractHashPolicy;
    static_assert(ContractModeFromByte(0) == BodyContractMode::kDisabled);
    static_assert(ContractModeFromByte(1) == BodyContractMode::kStructDispSafe);
    static_assert(ContractModeFromByte(2) == BodyContractMode::kStrictBody);
    static_assert(ContractModeFromByte(255) == BodyContractMode::kStrictBody);
    BodyContractEntry spec{};
    const PeView empty{};
    auto check = [&](uint32_t rva, bool ready, P policy) {
        return CheckInstallContract(empty, rva, ready, spec, BodyContractMode::kDisabled, policy);
    };
    if (check(0, false, P::Either) != R::MissingRva || check(1, false, P::Either) != R::ShortEntry ||
        check(1, true, P::Either) != R::MissingHash) return false;
    spec.body_hash_2 = 3;
    if (check(1, true, P::RequirePrimary) != R::MissingHash || check(1, true, P::Either) != R::Verified)
        return false;
    spec.disp_hash_1 = 4;
    if (check(1, true, P::RequirePrimary) != R::Verified) return false;

    struct Report {
        int body_contracts_total{}, body_contracts_missing_rva{}, body_contracts_short{},
            body_contracts_missing_hash{}, body_contracts_checked{}, body_contracts_slept{};
        char body_contract_skipped_names[8]{}, body_contract_slept_names[8]{};
    } report;
    ContractCoverage coverage;
    coverage.Record(report, R::MissingRva, "a");
    coverage.Record(report, R::ShortEntry, "b");
    coverage.Record(report, R::MissingHash, "c");
    coverage.Record(report, R::Verified, "d");
    coverage.Record(report, R::Mismatch, "e");
    coverage.Record(report, R::Mismatch, "f");
    return report.body_contracts_total == 6 && report.body_contracts_missing_rva == 1 &&
           report.body_contracts_short == 1 && report.body_contracts_missing_hash == 1 &&
           report.body_contracts_checked == 3 && report.body_contracts_slept == 2 &&
           !std::strcmp(report.body_contract_skipped_names, "a,b,c") &&
           !std::strcmp(report.body_contract_slept_names, "e,f");
}

static bool CheckScopedSequence() {
    using namespace sig_engine;
    uint8_t image[32]{};
    std::memset(image, 0x90, sizeof(image));
    PeView pe{};
    pe.base = reinterpret_cast<uintptr_t>(image);
    pe.size_of_image = sizeof(image);
    pe.valid = true;
    pe.text.ptr = image + 4;
    pe.text.va = 4;
    pe.text.vsize = sizeof(image) - 4;
    pe.pdata_fns = {{4, 8, 4}, {8, 16, 4}, {16, 20, 16}, {22, 28, 4}};
    constexpr uint8_t pair[] = {0x33, 0xc0};
    auto find = [&]() { return FindUniqueInsnSequence(pe, 4, pair, sizeof(pair)); };
    std::memcpy(image + 9, pair, 2);
    std::memcpy(image + 16, pair, 2);
    if (ContiguousFunctionEnd(pe, 4) != 16 || find() != 9 || ContiguousFunctionEnd(pe, 8)) return false;
    if (FindUniqueInsnSequence(pe, 4, pair, 1)) return false;
    std::memcpy(image + 5, pair, 2);
    if (find()) return false;
    std::memset(image + 4, 0x90, 12);
    if (find()) return false;
    image[4] = 0xb8;
    std::memcpy(image + 5, pair, 2);
    if (find()) return false;
    image[4] = 0x90;
    pe.pdata_fns[1].begin_rva = 9;
    return ContiguousFunctionEnd(pe, 4) == 8 && find() == 5;
}

static bool CheckScopedRel32() {
    using namespace sig_engine;
    uint8_t image[48]{};
    std::memset(image, 0x90, sizeof(image));
    PeView pe{};
    pe.base = reinterpret_cast<uintptr_t>(image);
    pe.valid = true;
    pe.size_of_image = sizeof(image);
    pe.text.ptr = image + 4;
    pe.text.va = 4;
    pe.text.vsize = sizeof(image) - 4;
    pe.pdata_fns = {{4, 10, 4}, {10, 32, 4}, {32, 48, 32}};
    constexpr uint8_t call[] = {0x33, 0xc0, 0xe8, 4, 0, 0, 0, 0x85, 0xc0};
    uint32_t site = 0;
    auto resolve = [&]() { return ResolveScopedRel32(pe, 4, {0x33,0xc0}, {0xe8}, {0x85,0xc0}, &site); };
    std::memcpy(image + 6, call, sizeof(call));
    std::memcpy(image + 32, call, sizeof(call));
    if (resolve() != 17 || site != 8) return false;
    std::memcpy(image + 18, call, sizeof(call));
    if (resolve() || site) return false;
    auto repeated = [&](size_t n, uint32_t* where = nullptr) {
        return ResolveScopedRel32(pe, 4, {0x33,0xc0}, {0xe8}, {0x85,0xc0}, where, n);
    };
    if (repeated(2)) return false;
    const int32_t back = -8;
    std::memcpy(image + 21, &back, 4);
    if (repeated(2) != 17 || repeated(1) || repeated(0) || repeated(3) ||
        repeated(2, &site) || site) return false;
    std::memcpy(image + 18, call, sizeof(call));
    std::memset(image + 6, 0x90, sizeof(call));
    if (resolve() != 29 || site != 20) return false;
    image[17] = 0xb8;
    if (resolve()) return false;
    constexpr uint8_t cmp[] = {0x80,0x3d,6,0,0,0,0,0x75,0x01};
    std::memcpy(image + 6, cmp, sizeof(cmp));
    if (ResolveScopedRel32(pe, 4, {}, {0x80,0x3d}, {0,0x75}) != 19 ||
        ResolveScopedRel32(pe, 4, {}, {0x80,0x3d}, {}) ||
        ResolveScopedRel32(pe, 4, {}, {0x80,0x3d}, {1}) ||
        ResolveScopedRel32(pe, 4, {}, {0x80}, {0,0})) return false;
    constexpr uint8_t jump[] = {0x0f,0x84,4,0,0,0,0x90};
    std::memcpy(image + 6, jump, sizeof(jump));
    if (ResolveScopedRel32(pe, 4, {}, {0x0f,0x84}, {0x90}, &site) != 16 || site != 6 ||
        ResolveScopedRel32(pe, 4, {}, {0x0f,0x85}, {0x90})) return false;
    std::memcpy(image + 6, cmp, sizeof(cmp));
    pe.pdata_fns[1].end_rva = 12;
    return !ResolveScopedRel32(pe, 4, {}, {0x80,0x3d}, {0});
}

static bool CheckBodyMatches() {
    using namespace sig_engine;
    uint8_t data[] = {0, 1, 2, 3, 4, 1, 2, 3, 4, 1, 2, 3, 4};
    PeView pe{};
    pe.valid = true;
    pe.base = reinterpret_cast<uintptr_t>(data);
    pe.size_of_image = sizeof(data);
    pe.text.ptr = data + 1;
    pe.text.va = 1;
    pe.text.vsize = sizeof(data) - 1;
    pe.pdata_fns = {{1,5,1}, {5,9,5}, {9,13,9}};
    const UnwindBodyKey key{4, Fnv1a64(data + 1, 4)};
    uint32_t rva = 99;
    ResolveUniqueBodies(pe, &key, &rva, 1);
    if (rva) return false;
    data[4] = data[12] = 0;
    ResolveUniqueBodies(pe, &key, &rva, 1);
    if (rva != 5) return false;
    data[8] = 0;
    ResolveUniqueBodies(pe, &key, &rva, 1);
    return !rva;
}

int main() {
    if (!CheckBodyMatches()) return 32;
    if (!CheckScopedRel32()) return 31;
    if (!CheckScopedSequence()) return 30;
    if (!CheckContractPolicies()) return 1;
    sig_engine::PeFingerprint fp{};
    fp.size_of_image = 4096;
    fp.has_file_sha256 = true;
    const std::string sha(64, '1');
    if (!fp.pe_sha256.FromHex(sha.c_str())) return 2;
    const std::string id = "\"size_of_image\":4096,\"pe_sha256\":\"" + sha + "\"";
    const std::string all = "\"force_disable_subsystems\":[\"aLL\"]";
    int failures = 0;
    sig_engine::OverrideTable table{};
    auto check = [&](const char* name, const std::string& json, bool valid) {
        const bool loaded = table.ParseFromString(json.data(), json.size(), fp);
        if (loaded != valid || table.matched_pe != valid ||
            table.IsSubsystemForceDisabled("example") != valid || (!valid && !table.Empty())) {
            std::fprintf(stderr, "Unexpected override state: %s\n", name);
            ++failures;
        }
    };
    check("flat", "{" + id + "," + all + "}", true);
    check("profile", "{\"profiles\":[{" + id + "," + all + "}]}", true);
    check("mixed", "{" + id + "," + all + ",\"profiles\":[{" + id + "}]}", false);
    check("mixed identity", "{" + id + "," + all + ",\"pe\":{" + id + "}}", false);
    check("nested identity", "{\"pe\":{" + id + "}," + all + "}", true);
    check("ignored root map", "{\"symbols\":{},\"profiles\":[{" + id + "," + all + "}]}", false);
    check("duplicate candidate", "{\"profiles\":[{" + id + "},{" + id + "," + all + "}]}", false);
    check("anchor at end", "{" + id + "," + all + ",\"anchor_probes\":[{\"rva\":4095,\"bytes\":[1]}]}", true);
    check("anchor past end", "{" + id + "," + all + ",\"anchor_probes\":[{\"rva\":4095,\"bytes\":[1,2]}]}", false);
    for (auto value : {" ALL ", "A LL", "A\\tLL", "A\\u0000LL", "A\\u00a0LL", "A\\u3000LL", ""}) {
        check(value, "{" + id + ",\"force_disable_subsystems\":[\"" + value + "\"]}", false);
    }
    return failures ? 1 : 0;
}
