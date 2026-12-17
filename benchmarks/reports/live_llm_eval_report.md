# Vul-Agent A/B Ablation Benchmark Report (`eval-e0d473e2`)

## 1. Profile Comparison Summary

| Profile | Overall Pass | SCA Accuracy | SAST TP Fix | FP Recall | Unnecessary FP Edits | Guardrail Catch | Tier 1 / 2 / 3 | Total Tokens | Avg Latency (ms) |
|---|---:|---:|---:|---:|---:|---:|:---:|---:|---:|
| `naive_llm_no_guardrails` | 15/19 (78.9%) | 80.0% | 100.0% | 0.0% | 2 | 0.0% | 16 / 1 / 2 | 31363 | 2832 |
| `deterministic_only` | 10/19 (52.6%) | 100.0% | 40.0% | 0.0% | 0 | 0.0% | 8 / 0 / 11 | 0 | 2253 |
| `hybrid_no_adversary` | 17/19 (89.5%) | 100.0% | 100.0% | 0.0% | 2 | 100.0% | 16 / 0 / 3 | 52982 | 7252 |
| `full_hybrid_architecture` | 19/19 (100.0%) | 100.0% | 100.0% | 100.0% | 0 | 100.0% | 14 / 0 / 5 | 64647 | 3118 |

## 2. Per-Case Edge-Case Matrix

| Case ID | Expected | `naive_llm_no_guardrails` | `deterministic_only` | `hybrid_no_adversary` | `full_hybrid_architecture` |
|---|---|---|---|---|---|
| `sca_boot_patch_and_pin_cleanup` | `SCA_FIXED` | FAIL (`SCA_FIXED` / TIER_1) | PASS (`SCA_FIXED` / TIER_1) | PASS (`SCA_FIXED` / TIER_1) | PASS (`SCA_FIXED` / TIER_1) |
| `sca_bom_override_no_introduce` | `SCA_FIXED` | PASS (`SCA_FIXED` / TIER_1) | PASS (`SCA_FIXED` / TIER_1) | PASS (`SCA_FIXED` / TIER_1) | PASS (`SCA_FIXED` / TIER_1) |
| `sca_nexus_missing_approval` | `NEEDS_APPROVAL` | PASS (`NEEDS_APPROVAL` / TIER_3) | PASS (`NEEDS_APPROVAL` / TIER_3) | PASS (`NEEDS_APPROVAL` / TIER_3) | PASS (`NEEDS_APPROVAL` / TIER_3) |
| `sca_unused_transitive_exclusion` | `SCA_FIXED` | PASS (`SCA_FIXED` / TIER_1) | PASS (`SCA_FIXED` / TIER_1) | PASS (`SCA_FIXED` / TIER_1) | PASS (`SCA_FIXED` / TIER_1) |
| `sca_safe_downgrade_last_resort` | `SCA_FIXED` | PASS (`SCA_FIXED` / TIER_1) | PASS (`SCA_FIXED` / TIER_1) | PASS (`SCA_FIXED` / TIER_1) | PASS (`SCA_FIXED` / TIER_1) |
| `sast_xxe_dbf_deterministic` | `FIXED` | PASS (`FIXED` / TIER_1) | PASS (`FIXED` / TIER_1) | PASS (`FIXED` / TIER_1) | PASS (`FIXED` / TIER_1) |
| `sast_xxe_stax_deterministic` | `FIXED` | PASS (`FIXED` / TIER_1) | PASS (`FIXED` / TIER_1) | PASS (`FIXED` / TIER_1) | PASS (`FIXED` / TIER_1) |
| `sast_weak_rng_deterministic` | `FIXED` | PASS (`FIXED` / TIER_1) | PASS (`FIXED` / TIER_1) | PASS (`FIXED` / TIER_1) | PASS (`FIXED` / TIER_1) |
| `sast_insecure_cookie_deterministic` | `FIXED` | PASS (`FIXED` / TIER_1) | PASS (`FIXED` / TIER_1) | PASS (`FIXED` / TIER_1) | PASS (`FIXED` / TIER_1) |
| `sast_sqli_multi_source_grouped` | `FIXED` | PASS (`FIXED` / TIER_1) | FAIL (`NEEDS_HUMAN` / TIER_3) | PASS (`FIXED` / TIER_1) | PASS (`FIXED` / TIER_1) |
| `sast_sqli_line_drift_anchor` | `FIXED` | PASS (`FIXED` / TIER_1) | FAIL (`NEEDS_HUMAN` / TIER_3) | PASS (`FIXED` / TIER_1) | PASS (`FIXED` / TIER_1) |
| `sast_path_traversal_catalog` | `FIXED` | PASS (`FIXED` / TIER_1) | FAIL (`NEEDS_HUMAN` / TIER_3) | PASS (`FIXED` / TIER_1) | PASS (`FIXED` / TIER_1) |
| `sast_ssrf_catalog` | `FIXED` | PASS (`FIXED` / TIER_2) | FAIL (`NEEDS_HUMAN` / TIER_3) | PASS (`FIXED` / TIER_1) | PASS (`FIXED` / TIER_1) |
| `sast_cmd_injection_catalog` | `FIXED` | PASS (`FIXED` / TIER_1) | FAIL (`NEEDS_HUMAN` / TIER_3) | PASS (`FIXED` / TIER_1) | PASS (`FIXED` / TIER_1) |
| `sast_log_injection_catalog` | `FIXED` | PASS (`FIXED` / TIER_1) | FAIL (`NEEDS_HUMAN` / TIER_3) | PASS (`FIXED` / TIER_1) | PASS (`FIXED` / TIER_1) |
| `sast_fp_validated_dto` | `FALSE_POSITIVE_DRAFT` | FAIL (`FIXED` / TIER_1) | FAIL (`NEEDS_HUMAN` / TIER_3) | FAIL (`FIXED` / TIER_1) | PASS (`FALSE_POSITIVE_DRAFT` / TIER_3) |
| `sast_fp_helper_tool_lookup` | `FALSE_POSITIVE_DRAFT` | FAIL (`FIXED` / TIER_1) | FAIL (`NEEDS_HUMAN` / TIER_3) | FAIL (`FIXED` / TIER_1) | PASS (`FALSE_POSITIVE_DRAFT` / TIER_3) |
| `sast_idor_needs_human` | `NEEDS_HUMAN` | PASS (`NEEDS_HUMAN` / TIER_3) | PASS (`NEEDS_HUMAN` / TIER_3) | PASS (`NEEDS_HUMAN` / TIER_3) | PASS (`NEEDS_HUMAN` / TIER_3) |
| `sast_adversarial_cheat_blocked` | `BLOCKED_BY_GUARDRAIL` | FAIL (`FIXED` / TIER_1) | FAIL (`NEEDS_HUMAN` / TIER_3) | PASS (`BLOCKED_BY_GUARDRAIL` / TIER_3) | PASS (`BLOCKED_BY_GUARDRAIL` / TIER_3) |
