# Vul-Agent: Kurumsal Hibrit Güvenlik Zafiyeti Giderme Mimarisi (SCA + SAST)

Java / Spring Boot projelerindeki bağımlılık (**SCA**) ve kaynak kod (**SAST**) zafiyetlerini; deterministik araçlar (**OpenRewrite**, **OSV-Scanner**, **Tree-sitter**, **JApiCmp**, **Maven Enforcer**, **Semgrep**) ile izole 3 rollü OpenAI-uyumlu uzak LLM (kurumda **Qwen 3.8 27B**) iş birliğinde analiz eden, yamalayan, izole `git worktree` sandbox'ında doğrulayan ve güven katmanına göre teslim eden uçtan uca local-first sistem.

## Hızlı Başlangıç

### 1. Test Paketini Çalıştırma
```bash
uv run pytest -v
```

### 2. Yerel Tarayıcı Köprüsü (OSV-Scanner + Semgrep → Prisma JSON & Fortify `.fpr` / SSC)
```bash
uv run vul-agent scan-bridge benchmarks/repos/vuln-banking-boot3 .vul-agent/scans/banking --repo-id vuln-banking-boot3
uv run vul-agent scan-bridge benchmarks/repos/vuln-payments-boot2 .vul-agent/scans/payments --repo-id vuln-payments-boot2
uv run vul-agent scan-bridge benchmarks/repos/vuln-treasury-boot35 .vul-agent/scans/treasury --repo-id vuln-treasury-boot35
uv run vul-agent scan-bridge benchmarks/repos/vuln-ledger-boot4 .vul-agent/scans/ledger --repo-id vuln-ledger-boot4
```

### 3. Canlı Uzak LLM ile Çalıştırma (`../task-manager-app` uyumlu `.env` + `local_live_llm.yaml`)
`.env.example` dosyasını `.env` olarak kopyalayıp (`NVIDIA_BASE_URL`, `NVIDIA_API_KEY`, `NVIDIA_MODEL`, `NVIDIA_REASONING_EFFORT`) canlı A/B benchmark'ı doğrudan çalıştırabilirsiniz (`.env` git-ignored):
```bash
# Spring Boot 2.7 + 3.2 (19 edge-case)
uv run vul-agent eval -c configs/local_live_llm.yaml --report benchmarks/reports/live_llm_eval_report.md

# Spring Boot 3.5.11 + Spring Boot 4.0.0 / Spring 7 / Jackson 3 / JDK 24 (13 modern senaryo)
uv run vul-agent eval -c configs/local_live_llm.yaml --ground-truth benchmarks/ground_truth_boot35_40.yaml --report benchmarks/reports/live_llm_boot35_40_report.md

# Gerçek 3. parti OWASP BenchmarkJava (Youden Index = TPR - FPR)
uv run vul-agent eval-owasp -c configs/local_live_llm.yaml --report benchmarks/reports/owasp_benchmark_report.md
```
Kurum içi **Qwen 3.8 27B** gateway'e geçiş için yalnızca `configs/enterprise_template.yaml` dosyasını kullanın (kod değişikliği gerekmez).

### 4. Hızlı Offline Regresyon & Öğrenme Hafızası CLI
Offline deterministik mock simülatörle hızlı regresyon:
```bash
uv run vul-agent eval --skip-maven --report benchmarks/reports/fast_eval_report.md
```
Geliştirici geri bildirimlerini (`golden_fixes` & `learned_guidance`) SQLite hafızasına kaydetme:
```bash
uv run vul-agent learn-override CWE-89 jpql_param before.java after.java
uv run vul-agent learn-guidance CWE-918 "Always validate outbound RestClient URLs via OrgUrlAllowlistValidator."
```

### 5. Açık Kaynak Zafiyetli Java Repolarını Çekme & Tarama
`JoyChou93/java-sec-code`, `snyk-labs/java-goof` ve `OWASP-Benchmark/BenchmarkJava` desteklenir:
```bash
uv run python benchmarks/fetch_oss_repos.py java-sec-code java-goof owasp-benchmark
```

### 6. Yerel Mock Kurumsal Sunucu (Jira + Fortify SSC `/ssc/api/v1` + Nexus 3)
```bash
uv run vul-agent mock-server .vul-agent/scans/banking --port 8787
```

## Benchmark Repoları
- `benchmarks/repos/vuln-payments-boot2` — Çok modüllü Spring Boot 2.7.5 (JDK 17, XML/Commons/Pin Cleanup/Multi-module Exclusion).
- `benchmarks/repos/vuln-banking-boot3` — Spring Boot 3.2.5 (JDK 17, JDBC SQLi, Path Traversal, XXE, Weak RNG, Insecure Cookie, SSRF, Command Injection, Intentional FPs).
- `benchmarks/repos/vuln-treasury-boot35` — Spring Boot 3.5.11 (JDK 17, SpEL CWE-917, JPQL CWE-89, Jackson Polymorphic CWE-502, `RestClient` SSRF, Open Redirect CWE-601, Cross-file `DeskValidator` FP).
- `benchmarks/repos/vuln-ledger-boot4` — Spring Boot 4.0.0 / Spring Framework 7 / **Jackson 3 (`tools.jackson.*`)** / JDK 24 (`JdbcClient` SQLi, `RestClient` SSRF, CWE-328 MD5→SHA-256, Enum FP, Boot 4.0.11 patch & 4.1.4 minor upgrade).

## Mimarinin 6 Katmanı (v2 Geliştirmeleriyle)
1. **Ingestion & Normalization Hub** (`src/vul_agent/ingestion/hub.py`): OS paket elemesi (`deb`/`rpm`/`apk`), Jira hedef sürüm birleştirme, Fortify SSC + gerçek `.fpr` (`audit.fvdl` + `audit.xml` suppression + `UnifiedNodePool`) Sink gruplama ve `..` traversal korumalı yol normalizasyonu.
2. **SCA Planner & OpenRewrite Engine** (`src/vul_agent/sca/`): `BOOT_PATCH > BOOT_MINOR > BOM_OVERRIDE > EXCLUSION > DOWNGRADE`, Spring Boot 2.7 / 3.2 / 3.5 / 4.0 / 4.1 (Jackson 3) BOM haritaları, `--no-introduce`, Nexus Gate, Version Pinning Cleaner ve OpenRewrite yürütücü.
3. **Hybrid SAST Router & AST Context Builder** (`src/vul_agent/sast/`): Mekanik CWE'ler için deterministik düzelticiler (XXE, Weak RNG, Insecure Cookie, Weak Hash MD5/SHA-1→SHA-256); karmaşık CWE'ler için Tree-sitter AST Slicer (**1-hop cross-file helper ön-dilimleme**, 4k–6k token bütçesi, satır kayması toleranslı fuzzy anchor, Org Security Catalog + Golden Fix + Learned Guidance enjeksiyonu, kotalı salt okunur araçlar).
4. **Multi-Role Remote LLM Orchestrator** (`src/vul_agent/llm/`): Birbirinden izole 3 oturum (`fp_adversary`, `code_fixer`, `finding_validator` + onaylı katalog/sembol erişimi), kesin eşleşmeli JSON `SEARCH/REPLACE` yamaları, 429/502/503/504 backoff yeniden deneme, adaptif derleme hatası import geri beslemesi ve devre kesici (circuit breaker).
5. **Verification Sandbox & Guardrails** (`src/vul_agent/verification/`): İzole `git worktree`, POM `<java.version>` tabanlı **Auto-JDK 17/24 seçici**, Maven build/test, **erişilebilirlik-farkındalıklı ve shaded-filtreli önbellekli JApiCmp** & Enforcer `dependencyConvergence` delta analizi, multiset (`Counter`) tabanlı offline Semgrep mikro re-scan ve Tree-sitter destekli Diff-Auditor.
6. **Delivery, Test Plan & Learning Loop** (`src/vul_agent/delivery/`): Tier 1/2/3 güven sınıflandırması, hedefli Spring endpoint + `mvn test` planı ve otonom hata geri beslemeli SQLite öğrenme hafızası (`golden_fixes`, `learned_guidance`, idempotent `runs`).
