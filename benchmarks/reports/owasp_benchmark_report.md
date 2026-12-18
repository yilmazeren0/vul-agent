# OWASP BenchmarkJava Live Triage Scorecard (`fp_adversary` + AST Slicer)

| Metric | Value |
|---|---:|
| Total Cases | 16 |
| True Positives (TP) / False Negatives (FN) | 8 / 0 |
| True Negatives (TN) / False Positives (FP) | 8 / 0 |
| True Positive Rate (TPR / Recall) | 100.0% |
| False Positive Rate (FPR) | 0.0% |
| **Official OWASP Youden Index (TPR - FPR)** | **100.0%** |
| Precision | 100.0% |
| Accuracy | 100.0% |
| Total Tokens / Avg Latency | 57895 / 10113 ms |

## Per-Case Results

| Test Name | Category | CWE | Ground Truth | `fp_adversary` Decision | Correct |
|---|---|---|---|---|---|
| `BenchmarkTest00008` | `sqli` | `CWE-89` | VULN (TP) | `CONFIRM` | PASS |
| `BenchmarkTest00018` | `sqli` | `CWE-89` | VULN (TP) | `CONFIRM` | PASS |
| `BenchmarkTest00052` | `sqli` | `CWE-89` | SAFE (FP) | `FALSE_POSITIVE_DRAFT` | PASS |
| `BenchmarkTest00104` | `sqli` | `CWE-89` | SAFE (FP) | `FALSE_POSITIVE_DRAFT` | PASS |
| `BenchmarkTest00001` | `pathtraver` | `CWE-22` | VULN (TP) | `CONFIRM` | PASS |
| `BenchmarkTest00002` | `pathtraver` | `CWE-22` | VULN (TP) | `CONFIRM` | PASS |
| `BenchmarkTest00063` | `pathtraver` | `CWE-22` | SAFE (FP) | `FALSE_POSITIVE_DRAFT` | PASS |
| `BenchmarkTest00064` | `pathtraver` | `CWE-22` | SAFE (FP) | `FALSE_POSITIVE_DRAFT` | PASS |
| `BenchmarkTest00006` | `cmdi` | `CWE-78` | VULN (TP) | `CONFIRM` | PASS |
| `BenchmarkTest00007` | `cmdi` | `CWE-78` | VULN (TP) | `CONFIRM` | PASS |
| `BenchmarkTest00051` | `cmdi` | `CWE-78` | SAFE (FP) | `FALSE_POSITIVE_DRAFT` | PASS |
| `BenchmarkTest00090` | `cmdi` | `CWE-78` | SAFE (FP) | `FALSE_POSITIVE_DRAFT` | PASS |
| `BenchmarkTest00013` | `xss` | `CWE-79` | VULN (TP) | `CONFIRM` | PASS |
| `BenchmarkTest00014` | `xss` | `CWE-79` | VULN (TP) | `CONFIRM` | PASS |
| `BenchmarkTest00147` | `xss` | `CWE-79` | SAFE (FP) | `FALSE_POSITIVE_DRAFT` | PASS |
| `BenchmarkTest00151` | `xss` | `CWE-79` | SAFE (FP) | `FALSE_POSITIVE_DRAFT` | PASS |
