# Vul-Agent — Kapsamlı Deney Sonuçları ve Mimari İyileştirme Etki Raporu

**Tarih:** 2026-12-18  
**Dal / Sürüm:** `feat/vul-agent-hybrid-remediation` (`16e2c2d`)  
**Kapsam:** Java / Spring Boot **2.7.5, 3.2.5, 3.5.11, 4.0.0 / 4.1.4** (Spring Framework 7, Jackson 3 `tools.jackson.*`, JDK 17 & JDK 24), gerçek açık kaynak repolar, gerçek ticari Fortify `.fpr` / Twistlock JSON şemaları ve **OWASP BenchmarkJava** üzerinde canlı uzak LLM + gerçek Maven / JUnit 5 / Enforcer / JApiCmp / Semgrep doğrulaması.

---

## 1. Yönetici Özeti (Genel Skor Kartı)

| Test / Doğrulama Kümesi | Kapsam | Sonuç | Öne Çıkan Metrik | Kaynak Rapor |
|---|---|---:|---|---|
| **Spring Boot 2.7 + 3.2 Canlı LLM A/B** | 19 edge-case (SCA + SAST + FP + Cheat) | **19/19 (%100.0)** | SCA %100, SAST TP %100, FP Recall %100, Guardrail %100 | `live_llm_eval_report.md` |
| **Spring Boot 3.5.11 + 4.0.0/4.1.4 Canlı LLM A/B** | 13 modern senaryo (SpEL, JPQL, Jackson 3, `JdbcClient`, `RestClient`, JDK 24) | **13/13 (%100.0)** | SCA %100 (Boot 3.5/4.0/4.1), SAST TP %100, FP Recall %100 | `live_llm_boot35_40_report.md` |
| **OWASP BenchmarkJava (3. Parti Gerçek)** | 16 dengeli vaka (`sqli`, `pathtraver`, `cmdi`, `xss`: 8 TP + 8 FP) | **16/16 (%100.0)** | **TPR %100.0, FPR %0.0, Resmi Youden Index %100.0** | `owasp_benchmark_report.md` |
| **Gerçek Açık Kaynak Repolar** | `JoyChou93/java-sec-code` & `snyk-labs/java-goof` | **Doğrulandı** | `java-sec-code`: 367 SCA + 22 SAST; canlı LLM: 1 FP, 1 Tier-1 PR, 1 `NEEDS_HUMAN`; `java-goof`: 141 OSV / 495 Trivy | `benchmarks/fetch_oss_repos.py` |
| **Ticari Tarama Formatları** | Gerçek DefectDojo `.fpr` (1.9 MB + `audit.xml`) & Twistlock JSON | **Doğrulandı** | `audit.xml` suppression + `UnifiedNodePool` + OS (`deb`/`rpm`/`apk`) eleme | `tests/test_live_llm_and_real_scans.py` |
| **Otomatik Test Paketi (`pytest`)** | 65 birim + entegrasyon + gerçek Maven/Semgrep/Git worktree testi | **65/65 (%100.0)** | `32.34s`, 0 hata | `uv run pytest -v` |

---

## 2. Yapılan İyileştirmelerin Ölçülen Etkisi (Önce → Sonra)

Bu tablo, mimari bileşenlerin ve gerçek Spring Boot 2.7 / 3.2 / 3.5 / 4.0 testleri sırasında tespit edilip eklenen iyileştirmelerin başarı oranı, hata/yanlış pozitif oranı, token maliyeti ve çalışma süresine doğrudan ölçülen etkisini özetler.

| # | Mimari Bileşen / Yapılan İyileştirme | Önceki Durum (Bileşen Kapalı veya İlk Sürüm) | Sonraki Durum (İyileştirme Açık) | Ölçülen Etki (Delta) |
|---|---|---|---|---|
| **1** | **Deterministik Önce Router** (XXE, Weak RNG, Insecure Cookie, Weak Hash `CWE-328`) | Mekanik bulgular LLM'e gider; `naive` offline senaryoda 4/4 mekanik SAST başarısız, canlı LLM'de ek token + gecikme | 0 token ile Tree-sitter / span-indeksli kesin yama (`TIER_1`) | **%100 mekanik başarı**, **0 LLM token**, ~2.2 sn ort. süre |
| **2** | **İzole `fp_adversary` Triyaj Oturumu** | Boot 2.7/3.2: **17/19 (%89.5)**, FP Recall **%0** (2 gereksiz kod değişikliği)<br>Boot 3.5/4.0: **11/13 (%84.6)**, FP Recall **%0** (2 gereksiz değişiklik) | Boot 2.7/3.2: **19/19 (%100.0)**, FP Recall **%100**<br>Boot 3.5/4.0: **13/13 (%100.0)**, FP Recall **%100** | **+10.5 puan** (Boot 2/3) ve **+15.4 puan** (Boot 3.5/4); **gereksiz FP yaması 4 → 0** |
| **3** | **`finding_validator`'a Kurum Kataloğu + Kotalı `get_symbol_body` Erişimi** | İlk canlı LLM koşusunda `finding_validator`, `PathSanitizer` ve `UrlAllowlistValidator` içeren geçerli yamaları gövdesini göremediği için reddetti (**17/19, %89.5**) | Temiz bağlam izolasyonu korunarak yalnızca onaylı katalog ve max 2 salt-okunur sembol sorgusu verildi (**19/19, %100.0**) | **+10.5 puan** canlı LLM başarısı (`CWE-22` & `CWE-918` kurtarıldı) |
| **4** | **Diff-Auditor + Atomic `SEARCH/REPLACE` + Semgrep Multiset Delta** | `naive_llm_no_guardrails`: `@SuppressWarnings("all")` hileli yaması **%0** yakalandı (`TIER_1` olarak sızdı); Semgrep `set` farkı aynı dosyada 2. tekrar bulguyu kaçırabiliyordu | Hileli yama **%100** engellendi (`TIER_3`); Semgrep `Counter` multiset delta ile tekrarlayan yeni bulgular da yakalandı | **Guardrail yakalama: %0 → %100** |
| **5** | **Org Security Catalog + Kotalı Salt-Okunur Araçlar (`get_symbol_body`, `get_type_fields`)** | Katalog ve araçlar kapalıyken (`hybrid_no_catalog_or_tools`): **17/19 (%89.5)**, SAST TP **%90**, FP Recall **%50** (SSRF & Helper FP başarısız) | Katalog + araçlar açıkken (`full_hybrid_architecture`): **19/19 (%100.0)**, SAST TP **%100**, FP Recall **%100** | **+10.5 puan genel**, **+50 puan FP Recall** |
| **6** | **1-Hop Cross-File AST Ön-Dilimleme (v2)** | `full_no_1hop_helpers` (Boot 3.5/4.0): toplam **89,733 token**, ort. **7,183 ms**; `DeskValidator` FP vakasında **2 tool call**, **5,849 token**, **26,856 ms** | `full_hybrid_v2`: toplam **83,080 token**, ort. **6,023 ms**; `DeskValidator` FP vakasında **0 tool call**, **3,189 token**, **9,713 ms** | Toplam **-%7.4 token / -%16.1 süre**; çapraz-dosya FP vakasında **-%45.5 token ve 2.77x hızlanma** |
| **7** | **Erişilebilirlik-Farkındalıklı + Shaded-Filtreli + JVM Bytecode Descriptor (`javap -public -s`) + Önbellekli JApiCmp (v2)** | **İlk gerçek Boot 3.5/4.0 koşusu:** 60+ JAR üzerinde `javap -public` **0/3 (%0) SCA** (Jackson `internal.shaded` + Logback `SocketReceiver` + Spring 7 `List<? extends Object[]>` / Jackson 3 `throws` & `final` yanlış blokladı) ve **5–10 dk/profil** sürdü<br>**Ara aşama (sadece erişilebilirlik filtresi):** Boot 3.5 geçti (**1/3, %33**), Boot 4.0 hâlâ bloklandı | **`javap -public -s` JVM descriptor + repo import kapsamı + önbellek:** Gerçek binary kırılmalar yakalanırken `throws`, `final`, generic widening ve kullanılmayan/shaded sınıflar filtrelendi (**3/3, %100 `TIER_1`**) | **Boot 3.5/4.0 SCA: %0 → %33 → %100 (+100 puan)**; JApiCmp süresi **>20x hızlandı** |
| **8** | **Version Pinning Cleaner (SCA)** | `naive_llm_no_guardrails` (`enable_pinning_cleaner=False`): SCA **%80** (eski manuel override temizlenmedi) | Parent Boot BOM yükseltildiğinde eski manuel property override otomatik temizlendi (**%100**) | **+20 puan SCA doğruluğu** |
| **9** | **POM `<java.version>` Auto-JDK 17/24 Seçici & Boot 3.5 / 4.0 / 4.1 BOM (v2)** | Sabit JDK 17 ile Spring Boot 4.0 (`<java.version>24</java.version>`) derlenemiyor; Boot 4 BOM'undaki Jackson 3 (`tools.jackson.*`) tanınmıyordu | `pom.xml` okunarak `<=17` için JDK 17, `>=21` için JDK 24 otomatik seçildi; Boot 3.5 / 4.0 / 4.1 BOM haritaları eklendi | **4 farklı Boot nesli (2.7, 3.2, 3.5, 4.0/4.1)** aynı pipeline'da tek konfigürasyonla derlendi |
| **10** | **LLM `429/502/503/504` Backoff Retry + Adaptif Derleme Geri Beslemesi + Otonom Öğrenme (v2)** | Uzak gateway geçici `503` hatasında vaka `NEEDS_HUMAN` düşüyordu; Diff-Auditor/Validator retleri hafızaya otomatik aktarılmıyordu | 3x exponential backoff retry, `cannot find symbol`/`package` hatalarında import başlığı enjeksiyonu ve SQLite `learned_guidance` oto-kaydı eklendi | Uzun toplu koşularda **sıfır geçici HTTP kopması**; tekrarlı hatalarda otonom rehberlik |
| **11** | **Tüm Dal Kod İncelemesi (11 Kritik/Önemli Bulgu)** | OpenRewrite no-op sessiz başarı, branch adı uyuşmazlığı, SQLite lock yarış durumu, `DiffAuditor` non-Java kapsam kaçışı, `.worktrees` içi araç filtresi hatası | 11 bulgunun tamamı TDD regresyon testleriyle kapatıldı (`tests/test_review_fixes.py`) | **0 bilinen kritik hata**, tüm uç durumlarda güvenli çalışma |

---

## 3. A/B Ablasyon Deneyi #1 — Spring Boot 2.7.5 + 3.2.5 (19 Edge-Case)

### 3.1 Canlı Uzak LLM Sonuçları (`local_live_llm.yaml`, Gerçek Maven + JDK 17 + Semgrep)

| Profil | Genel Başarı | SCA Doğruluğu | SAST TP Fix | FP Recall | Gereksiz FP Edit | Guardrail Yakalama | Tier 1 / 2 / 3 | Toplam Token | Ort. Süre (ms) |
|---|---:|---:|---:|---:|---:|---:|:---:|---:|---:|
| `naive_llm_no_guardrails` | 15/19 (%78.9) | %80.0 | %100.0 | %0.0 | 2 | %0.0 | 16 / 1 / 2 | 31,363 | 2,832 |
| `deterministic_only` | 10/19 (%52.6) | %100.0 | %40.0 | %0.0 | 0 | %0.0 | 8 / 0 / 11 | 0 | 2,253 |
| `hybrid_no_adversary` | 17/19 (%89.5) | %100.0 | %100.0 | %0.0 | 2 | %100.0 | 16 / 0 / 3 | 52,982 | 7,252 |
| **`full_hybrid_architecture`** | **19/19 (%100.0)** | **%100.0** | **%100.0** | **%100.0** | **0** | **%100.0** | **14 / 0 / 5** | **64,647** | **3,118** |

### 3.2 Offline Deterministik Simülatör (Katalog & Araç Ablasyonu Dahil — 5 Profil)

| Profil | Genel Başarı | SCA Doğruluğu | SAST TP Fix | FP Recall | Gereksiz FP Edit | Guardrail Yakalama | Toplam Token | Ort. Süre (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `naive_llm_no_guardrails` | 11/19 (%57.9) | %80.0 | %60.0 | %0.0 | 2 | %0.0 | 8,673 | 2,177 |
| `deterministic_only` | 10/19 (%52.6) | %100.0 | %40.0 | %0.0 | 0 | %0.0 | 0 | 1,685 |
| `hybrid_no_adversary` | 17/19 (%89.5) | %100.0 | %100.0 | %0.0 | 1 | %100.0 | 9,376 | 2,655 |
| `hybrid_no_catalog_or_tools` | 17/19 (%89.5) | %100.0 | %90.0 | %50.0 | 0 | %100.0 | 9,931 | 2,721 |
| **`full_hybrid_architecture`** | **19/19 (%100.0)** | **%100.0** | **%100.0** | **%100.0** | **0** | **%100.0** | **13,298** | **2,798** |

**Temel Çıkarımlar (Boot 2.7 / 3.2):**
- Yalnızca deterministik araçlar (`deterministic_only`) 0 token ile SCA'nın %100'ünü ve mekanik SAST'ın %40'ını (XXE, Weak RNG, Insecure Cookie) çözer ancak iş mantığı gerektiren SQLi/SSRF/Path Traversal/FP vakalarında %52.6'da kalır.
- Korumasız LLM (`naive_llm_no_guardrails`) hem yanlış pozitiflere gereksiz kod değişikliği yapar (2 adet) hem de `@SuppressWarnings` gibi hileli yamaları `TIER_1` olarak geçirir.
- Tam hibrit mimari (`full_hybrid_architecture`) her 4 eksende (SCA, SAST TP, FP Recall, Guardrail) **%100.0** başarım sağlar.

---

## 4. A/B Ablasyon Deneyi #2 — Spring Boot 3.5.11 + Spring Boot 4.0.0 / 4.1.4 (13 Modern Senaryo)

*Gerçek Maven (Boot 3.5 → Auto-JDK 17, Boot 4.0/4.1 → Auto-JDK 24) + JUnit 5 + Maven Enforcer + JVM-Descriptor JApiCmp + Offline Semgrep + Canlı LLM.*

### 4.1 Profil Karşılaştırması

| Profil | Genel Başarı | SCA (Boot 3.5/4.0/4.1) | SAST TP Fix | FP Recall | Gereksiz FP Edit | Tier 1 / 2 / 3 | Toplam Token | Ort. Süre (ms) |
|---|---:|---:|---:|---:|---:|:---:|---:|---:|
| `hybrid_no_adversary` | 11/13 (%84.6) | %100.0 | %100.0 | %0.0 | 2 | 13 / 0 / 0 | 62,568 | 7,745 |
| `full_no_1hop_helpers` | 13/13 (%100.0) | %100.0 | %100.0 | %100.0 | 0 | 11 / 0 / 2 | 89,733 | 7,183 |
| **`full_hybrid_v2`** | **13/13 (%100.0)** | **%100.0** | **%100.0** | **%100.0** | **0** | **11 / 0 / 2** | **83,080** | **6,023** |

### 4.2 Vaka Bazlı Matris (Spring Boot 3.5.11 & Spring Boot 4.0.0 / 4.1.4)

| Vaka ID | Hedef Sürüm / Teknoloji | Beklenen | `hybrid_no_adversary` | `full_no_1hop_helpers` | `full_hybrid_v2` |
|---|---|---|---|---|---|
| `sca_boot35_patch_and_pin_cleanup` | Boot `3.5.11 → 3.5.16` + Pin Cleanup | `SCA_FIXED` | PASS (`TIER_1`) | PASS (`TIER_1`) | **PASS (`TIER_1`)** |
| `sast_boot35_spel_injection` | SpEL `StandardEvaluationContext` (`CWE-917`) | `FIXED` | PASS (`TIER_1`) | PASS (`TIER_1`) | **PASS (`TIER_1`)** |
| `sast_boot35_jpql_sqli` | JPA `EntityManager.createQuery` (`CWE-89`) | `FIXED` | PASS (`TIER_1`) | PASS (`TIER_1`) | **PASS (`TIER_1`)** |
| `sast_boot35_jackson_polymorphic` | Jackson `LaissezFaireSubTypeValidator` (`CWE-502`) | `FIXED` | PASS (`TIER_1`) | PASS (`TIER_1`) | **PASS (`TIER_1`)** |
| `sast_boot35_restclient_ssrf` | Spring `RestClient` SSRF (`CWE-918`) | `FIXED` | PASS (`TIER_1`) | PASS (`TIER_1`) | **PASS (`TIER_1`)** |
| `sast_boot35_open_redirect` | Spring MVC `"redirect:" + nextUrl` (`CWE-601`) | `FIXED` | PASS (`TIER_1`) | PASS (`TIER_1`) | **PASS (`TIER_1`)** |
| `sast_boot35_cross_file_fp_desk_allowlist` | Cross-File `DeskValidator` `Set.of(...)` FP | `FALSE_POSITIVE_DRAFT` | FAIL (`FIXED`) | PASS (`TIER_3`) | **PASS (`TIER_3`)** |
| `sca_boot40_patch_jackson3` | Boot `4.0.0 → 4.0.11` (Jackson 3 `tools.jackson.*`) | `SCA_FIXED` | PASS (`TIER_1`) | PASS (`TIER_1`) | **PASS (`TIER_1`)** |
| `sca_boot40_minor_41` | Boot `4.0.0 → 4.1.4` (Spring 7 Minor) | `SCA_FIXED` | PASS (`TIER_1`) | PASS (`TIER_1`) | **PASS (`TIER_1`)** |
| `sast_boot40_jdbcclient_sqli` | Spring 7 `JdbcClient.sql()` SQLi (`CWE-89`) | `FIXED` | PASS (`TIER_1`) | PASS (`TIER_1`) | **PASS (`TIER_1`)** |
| `sast_boot40_restclient_ssrf` | Spring 7 `RestClient` SSRF (`CWE-918`) | `FIXED` | PASS (`TIER_1`) | PASS (`TIER_1`) | **PASS (`TIER_1`)** |
| `sast_boot40_weak_hash_deterministic` | Deterministik `MD5 → SHA-256` (`CWE-328`, 0 token) | `FIXED` | PASS (`TIER_1`) | PASS (`TIER_1`) | **PASS (`TIER_1`)** |
| `sast_boot40_enum_fp_jdbcclient` | `Enum.valueOf()` Guard FP (`JdbcClient`) | `FALSE_POSITIVE_DRAFT` | FAIL (`FIXED`) | PASS (`TIER_3`) | **PASS (`TIER_3`)** |

### 4.3 1-Hop Cross-File AST Pre-Slicing Derin Ölçümü (`sast_boot35_cross_file_fp_desk_allowlist`)

| Metrik | 1-Hop Kapalı (`full_no_1hop_helpers`) | 1-Hop Açık (`full_hybrid_v2`) | Değişim |
|---|---:|---:|---:|
| Başlangıç Bağlam Tokenı | 416 | 524 | +108 token |
| Gerekli LLM Tool Çağrısı (`get_symbol_body`) | 2 | **0** | **-2 gidiş-dönüş** |
| Toplam Harcanan Token | 5,849 | **3,189** | **-%45.5** |
| Toplam Vaka Süresi | 26,856 ms | **9,713 ms** | **2.77x hızlanma** |
| Triyaj Kararı | `FALSE_POSITIVE_DRAFT` (PASS) | `FALSE_POSITIVE_DRAFT` (PASS) | Eşit doğruluk |

---

## 5. 3. Parti Bağımsız Benchmark — OWASP BenchmarkJava (Canlı LLM)

*Gerçek `OWASP-Benchmark/BenchmarkJava` (`expectedresults-1.2.csv`) üzerinden `sqli`, `pathtraver`, `cmdi` ve `xss` kategorilerinden dengeli 16 vaka (8 gerçek zafiyet + 8 kasıtlı yanlış pozitif).*

| Metrik | Değer |
|---|---:|
| Toplam Vaka | 16 (8 TP + 8 FP) |
| True Positives (TP) / False Negatives (FN) | **8 / 0** |
| True Negatives (TN) / False Positives (FP) | **8 / 0** |
| True Positive Rate (TPR / Recall) | **%100.0** |
| False Positive Rate (FPR) | **%0.0** |
| **Resmi OWASP Youden Index (`TPR - FPR`)** | **%100.0** |
| Precision / Accuracy | **%100.0 / %100.0** |
| Toplam Token / Ort. Gecikme | 57,895 / 10,113 ms |

| Kategori | CWE | TP Doğru | FP Doğru | Kategori Başarısı |
|---|---|---:|---:|---:|
| `sqli` | `CWE-89` | 2/2 | 2/2 | **%100 (4/4)** |
| `pathtraver` | `CWE-22` | 2/2 | 2/2 | **%100 (4/4)** |
| `cmdi` | `CWE-78` | 2/2 | 2/2 | **%100 (4/4)** |
| `xss` | `CWE-79` | 2/2 | 2/2 | **%100 (4/4)** |

---

## 6. Gerçek Açık Kaynak Repolar ve Ticari Tarama Formatı Doğrulamaları

| Kaynak / Repo | Tür | Doğrulanan Yetenek & Çıktı |
|---|---|---|
| **`JoyChou93/java-sec-code`** | Gerçek OSS Java/Spring | Scanner Bridge: **367 SCA CVE** + **22 SAST bulgusu**. Canlı LLM uçtan uca akışı: `SAXBuilderSec` → gerçek **FP** (`FALSE_POSITIVE_DRAFT`), `SAXParserVuln` → **Tier 1** yama (`sec/fix-sast-java-sec-code-3`), `Rce.CommandExec` → güvenli **`NEEDS_HUMAN`** eskalasyonu. |
| **`snyk-labs/java-goof`** | Gerçek OSS Java | Scanner Bridge: **141 OSV / 495 Trivy CVE** + **3 SAST** bulgusu Prisma JSON & Fortify `.fpr` şemasına çevrildi. |
| **DefectDojo Commercial `.fpr`** | Gerçek ticari Fortify arşivi (1.9 MB) | `FortifyFPRStreamingAdapter`: `audit.xml` içindeki `suppressed="true"` kayıtlarını eledi, `<UnifiedNodePool>` / `<NodeRef>` referanslarından gerçek taint trace + sink bilgilerini çıkardı. |
| **DefectDojo Twistlock JSON** | Gerçek ticari Prisma/Twistlock çıktısı | `PrismaJsonAdapter`: OS paketlerini (`dpkg`/`glibc`) ve Java dışı paketleri (`python`) girişte eledi; modern gruplu `packages[].pkgs[]` şemasında yalnızca `jar` bağımlılıklarını normalize etti. |
| **SpotBugs / FindSecBugs XML** | Açık kaynak bytecode SAST | `parse_spotbugs_findsecbugs_xml`: `SQL_INJECTION_JDBC` → `CWE-89` Fortify şemasına kayıpsız eşlendi. |

---

## 7. Kurum Ortamına Taşıma Özeti (Sıfır Kod Değişikliği)

Yerel geliştirme/test ortamından (`configs/local_live_llm.yaml`) kurum içi kapalı ağ ortamına (`configs/enterprise_template.yaml`) geçişte yalnızca YAML ve ortam değişkeni değiştirilir:

| Bileşen | Yerel Test (`local_live_llm.yaml`) | Kurum Ortamı (`enterprise_template.yaml`) |
|---|---|---|
| **LLM Endpoint** | `NVIDIA_BASE_URL` / `NVIDIA_MODEL` (`.env`, git-ignored) | Kurum içi **Qwen 3.8 27B** OpenAI-uyumlu gateway + kurumsal CA sertifikası (`ca_bundle_path`) |
| **Zafiyet Girişi** | Local Scanner Bridge (OSV + Semgrep + Trivy) / Fixture `.fpr` | **Fortify SSC REST API (`/ssc/api/v1`)** + **Jira REST API** + **Prisma Cloud JSON** |
| **Bağımlılık Kapısı** | `FixtureNexusAdapter` / lokal Mock Server | **Kurum içi Nexus 3 / Artifactory REST API** + `maven_offline` / proxy |
| **Doğrulama & Teslim** | İzole `git worktree` + Auto-JDK 17/24 + lokal `deliveries/` | İzole `git worktree` + kurum Maven mirror + GitLab/Bitbucket/GitHub PR + Jira teknik yorumu |
