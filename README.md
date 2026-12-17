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
```

### 3. Uzak OpenAI-Uyumlu LLM'e Bağlanma (Örn. Qwen 3.8 27B)
`configs/local_default.yaml` veya `configs/enterprise_template.yaml` içinde yalnızca konfigürasyonu değiştirin (kod değişikliği gerekmez):
```yaml
llm:
  mode: openai_compatible
  base_url: https://your-remote-llm-gateway/v1
  api_key_env: VUL_AGENT_LLM_API_KEY
  model: qwen-3.8-27b
  temperature: 0.0
```
Ardından:
```bash
export VUL_AGENT_LLM_API_KEY="..."
uv run vul-agent eval --config configs/local_default.yaml --report benchmarks/reports/remote_llm_eval.md
```

### 4. A/B Ablasyon Benchmark'ını Çalıştırma (19 Edge-Case × 5 Profil)
Gerçek Maven derleme + JUnit 5 test + Semgrep mikro re-scan ile:
```bash
uv run vul-agent eval --report benchmarks/reports/latest_eval_report.md
```
Hızlı (Maven atlayarak):
```bash
uv run vul-agent eval --skip-maven --report benchmarks/reports/fast_eval_report.md
```

### 5. Açık Kaynak Zafiyetli Java Repolarını Çekme & Tarama
```bash
uv run python benchmarks/fetch_oss_repos.py java-goof spring-petclinic-legacy
```

### 6. Yerel Mock Kurumsal Sunucu (Jira + Fortify SSC `/ssc/api/v1` + Nexus 3)
```bash
uv run vul-agent mock-server .vul-agent/scans/banking --port 8787
```

## Mimarinin 6 Katmanı
1. **Ingestion & Normalization Hub** (`src/vul_agent/ingestion/hub.py`): OS paket elemesi (`deb`/`rpm`/`apk`), Jira hedef sürüm birleştirme, Fortify Sink bazlı gruplama ve Windows/container yol normalizasyonu.
2. **SCA Planner & OpenRewrite Engine** (`src/vul_agent/sca/`): `BOOT_PATCH > BOOT_MINOR > BOM_OVERRIDE > EXCLUSION > DOWNGRADE`, `--no-introduce`, Nexus Gate, Version Pinning Cleaner ve OpenRewrite reçete yürütücü.
3. **Hybrid SAST Router & AST Context Builder** (`src/vul_agent/sast/`): Mekanik CWE'ler için deterministik düzelticiler (XXE, Weak RNG, Insecure Cookie); karmaşık CWE'ler için Tree-sitter AST Slicer (4k–6k token bütçesi, satır kayması toleranslı fuzzy anchor, Org Security Catalog + Golden Fix enjeksiyonu, kotalı salt okunur araçlar).
4. **Multi-Role Remote LLM Orchestrator** (`src/vul_agent/llm/`): Birbirinden izole 3 oturum (`fp_adversary`, `code_fixer`, `finding_validator`), kesin eşleşmeli JSON `SEARCH/REPLACE` yamaları ve tekrarlayan derleme hatasında devre kesici (circuit breaker).
5. **Verification Sandbox & Guardrails** (`src/vul_agent/verification/`): İzole `git worktree`, Maven build/test, JApiCmp & Enforcer `dependencyConvergence` delta analizi, offline Semgrep mikro re-scan ve Tree-sitter destekli Diff-Auditor.
6. **Delivery, Test Plan & Learning Loop** (`src/vul_agent/delivery/`): Tier 1/2/3 güven sınıflandırması, hedefli Spring endpoint + `mvn test` planı ve SQLite öğrenme hafızası (`golden_fixes`, `learned_guidance`, idempotent `runs`).
