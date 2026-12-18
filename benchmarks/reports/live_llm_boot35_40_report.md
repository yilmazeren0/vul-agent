# Vul-Agent A/B Ablation Benchmark Report (`eval-d945406c`)

## 1. Profile Comparison Summary

| Profile | Overall Pass | SCA Accuracy | SAST TP Fix | FP Recall | Unnecessary FP Edits | Guardrail Catch | Tier 1 / 2 / 3 | Total Tokens | Avg Latency (ms) |
|---|---:|---:|---:|---:|---:|---:|:---:|---:|---:|
| `hybrid_no_adversary` | 11/13 (84.6%) | 100.0% | 100.0% | 0.0% | 2 | 0.0% | 13 / 0 / 0 | 62568 | 7745 |
| `full_no_1hop_helpers` | 13/13 (100.0%) | 100.0% | 100.0% | 100.0% | 0 | 0.0% | 11 / 0 / 2 | 89733 | 7183 |
| `full_hybrid_v2` | 13/13 (100.0%) | 100.0% | 100.0% | 100.0% | 0 | 0.0% | 11 / 0 / 2 | 83080 | 6023 |

## 2. Per-Case Edge-Case Matrix

| Case ID | Expected | `hybrid_no_adversary` | `full_no_1hop_helpers` | `full_hybrid_v2` |
|---|---|---|---|---|
| `sca_boot35_patch_and_pin_cleanup` | `SCA_FIXED` | PASS (`SCA_FIXED` / TIER_1) | PASS (`SCA_FIXED` / TIER_1) | PASS (`SCA_FIXED` / TIER_1) |
| `sast_boot35_spel_injection` | `FIXED` | PASS (`FIXED` / TIER_1) | PASS (`FIXED` / TIER_1) | PASS (`FIXED` / TIER_1) |
| `sast_boot35_jpql_sqli` | `FIXED` | PASS (`FIXED` / TIER_1) | PASS (`FIXED` / TIER_1) | PASS (`FIXED` / TIER_1) |
| `sast_boot35_jackson_polymorphic` | `FIXED` | PASS (`FIXED` / TIER_1) | PASS (`FIXED` / TIER_1) | PASS (`FIXED` / TIER_1) |
| `sast_boot35_restclient_ssrf` | `FIXED` | PASS (`FIXED` / TIER_1) | PASS (`FIXED` / TIER_1) | PASS (`FIXED` / TIER_1) |
| `sast_boot35_open_redirect` | `FIXED` | PASS (`FIXED` / TIER_1) | PASS (`FIXED` / TIER_1) | PASS (`FIXED` / TIER_1) |
| `sast_boot35_cross_file_fp_desk_allowlist` | `FALSE_POSITIVE_DRAFT` | FAIL (`FIXED` / TIER_1) | PASS (`FALSE_POSITIVE_DRAFT` / TIER_3) | PASS (`FALSE_POSITIVE_DRAFT` / TIER_3) |
| `sca_boot40_patch_jackson3` | `SCA_FIXED` | PASS (`SCA_FIXED` / TIER_1) | PASS (`SCA_FIXED` / TIER_1) | PASS (`SCA_FIXED` / TIER_1) |
| `sca_boot40_minor_41` | `SCA_FIXED` | PASS (`SCA_FIXED` / TIER_1) | PASS (`SCA_FIXED` / TIER_1) | PASS (`SCA_FIXED` / TIER_1) |
| `sast_boot40_jdbcclient_sqli` | `FIXED` | PASS (`FIXED` / TIER_1) | PASS (`FIXED` / TIER_1) | PASS (`FIXED` / TIER_1) |
| `sast_boot40_restclient_ssrf` | `FIXED` | PASS (`FIXED` / TIER_1) | PASS (`FIXED` / TIER_1) | PASS (`FIXED` / TIER_1) |
| `sast_boot40_weak_hash_deterministic` | `FIXED` | PASS (`FIXED` / TIER_1) | PASS (`FIXED` / TIER_1) | PASS (`FIXED` / TIER_1) |
| `sast_boot40_enum_fp_jdbcclient` | `FALSE_POSITIVE_DRAFT` | FAIL (`FIXED` / TIER_1) | PASS (`FALSE_POSITIVE_DRAFT` / TIER_3) | PASS (`FALSE_POSITIVE_DRAFT` / TIER_3) |
