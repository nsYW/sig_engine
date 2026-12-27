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

int main() {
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
