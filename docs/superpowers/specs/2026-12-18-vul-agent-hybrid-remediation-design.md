# Vul-Agent: Kurumsal Hibrit Güvenlik Zafiyeti Giderme Mimarisi (SCA + SAST) — Tasarım Dokümanı

**Tarih:** 2026-12-18  
**Durum:** Onaylandı  
**Kapsam:** Java / Spring Boot projeleri için uçtan uca 6 katmanlı hibrit SCA + SAST zafiyet giderme sistemi, yerel test scanner köprüsü, zafiyetli test repo korpusu ve A/B ablasyon değerlendirme düzeneği.

---

## 1. Amaç ve Kapsam

### Amaç
Java / Spring Boot servislerindeki bağımlılık (SCA) ve kaynak kod (SAST) zafiyetlerini; deterministik araçları (**OpenRewrite**, **OSV-Scanner**, **Tree-sitter**, **JApiCmp**, **Maven Enforcer**, **Semgrep**) önceliklendirerek, bağlam gerektiren SAST kararlarını ise izole 3 rollü OpenAI-uyumlu uzak LLM (kurumda **Qwen 3.8 27B**) oturumlarına devrederek otomatik analiz eden, yamalayan, izole sandbox'ta doğrulayan ve güven katmanına göre teslim eden local-first kurumsal mimariyi uçtan uca kurmak ve ölçülebilir benchmark'larla doğrulamak.

### Kapsam İçi
- **6 Katmanlı Boru Hattı:** Ingestion & Normalization Hub → SCA Planner & OpenRewrite Engine → Hybrid SAST Router & AST Context Builder → Multi-Role LLM Orchestrator → Verification Sandbox & Guardrails → Delivery, Targeted Test Plan & SQLite Learning Loop.
- **Lokal-First Adapter Katmanı:** Jira, Prisma Cloud, Fortify SSC REST API (`/api/v1`) + streaming `.fpr` (`audit.fvdl`), Nexus/Artifactory, Git Worktree/PR ve OpenAI-uyumlu uzak LLM bağlantılarının tümü arayüzler arkasında soyutlanır; kuruma geçiş yalnızca YAML/env konfigürasyon değişimiyle (kapalı ağ, iç Nexus, kurum CA sertifikası, uzak Qwen 3.8 27B endpoint'i) yapılır.
- **Yerel Tarayıcı Köprüsü & Test Korpusu (Seçenek A):** Ticari lisanslı Fortify SSC/SCA ve Prisma Cloud/`twistcli` yerine yerelde gerçek açık kaynak tarayıcılar (**OSV-Scanner**, **Trivy**, **Semgrep**) çalıştırılır ve çıktıları birebir Prisma Cloud JSON ve Fortify `.fpr` (`audit.fvdl`) / SSC REST API şemalarına dönüştürülür.
- **A/B & Ablasyon Değerlendirme Motoru:** Sentetik (Spring Boot 2.7 multi-module + Spring Boot 3.2 SAST/edge-case) ve açık kaynak zafiyetli Java repoları üzerinde tüm edge case'leri ve mimari konfigürasyon farklarını (başarı oranı, hata/regresyon oranı, FP hassasiyeti, Diff-Auditor yakalama oranı, token/süre maliyeti) ölçer.

### Kapsam Dışı (Non-Goals & Anti-Goals)
- İşletim sistemi / konteyner OS yamaları (`deb`, `rpm`, `apk` — girişte elenir).
- VEX / reachability istisna dosyası üretimi.
- `fcli` dış CLI bağımlılığı.
- Doğrulama kapılarını geçmeyen hiçbir yamanın ana dala veya hazır PR'a (Tier 1) ulaşması (anti-goal).
- Modelin unified diff üretmesi veya bütün Java dosyasını bağlama alması (anti-goal).

---

## 2. Değerlendirilen Yaklaşımlar ve Seçilen Mimari

### Seçenek A (Seçildi): Python Orkestratör + Gerçek Java/Maven Doğrulama Araçları + Açık Kaynak Tarayıcı Şema Köprüsü
- **Yapı:** Python 3.12+ (`uv`) çekirdek orkestratör, `tree-sitter-java`, Pydantic v2 şemaları, SQLite hafıza/run-state, `httpx` kurumsal adaptörler (özel CA destekli); doğrulama ve tarama katmanında gerçek `mvn`, OpenRewrite, OSV-Scanner, Trivy, Semgrep, JApiCmp ve Maven Enforcer.
- **Artıları:** Tree-sitter, LLM structured output, HTTP adaptörler, SQLite ve A/B eval analizi Python'da hızlı ve deterministik; Java derleme/OpenRewrite/JApiCmp/Enforcer gerçek JVM/Maven ekosisteminde eksiksiz çalışır; ticari lisans olmadan Fortify/Prisma adaptörlerinin %100'ü gerçek tarama çıktılarıyla test edilir.
- **Ödünleşimi:** Python + JVM ikili runtime koordinasyonu (subprocess sözleşmeleri ve JDK sürüm yönetimi dikkatli yönetilmelidir).

### Seçenek B (Elendi): Tamamen Java/Spring Boot Orkestratör
- **Neden elendi:** Tree-sitter binding, hızlı deney/ablasyon betikleri, esnek HTTP mock/fixture üretimi ve LLM şema zorlamalı akışlar geliştirme hızını gereksiz yavaşlatır; kurumsal entegrasyon tarafında ekstra fayda sağlamaz.

### Seçenek C (Elendi): Kurumsal Fortify/Twistlock Canlı Tenant Bağımlılığı
- **Neden elendi:** Kişisel geliştirme makinesinde ticari lisans olmadan kurulamaz ve lokal-first test ilkesini bozar.

---

## 3. Kritik Mimari Kısıtlar ve Ek Güvenceler

| Kısıt Alanı | Bağlayıcı Kural |
|---|---|
| **Yama Formatı** | LLM çıktısı asla unified diff olamaz; kesin eşleşen JSON `SEARCH / REPLACE` blokları üretilir (dosyada tam 1 eşleşme şartı). |
| **Delta Yaklaşımı** | Mevcut projedeki eski JApiCmp / Enforcer / Semgrep uyarıları bloklayıcı değildir; yalnızca otomasyonun yaptığı değişikliğin *yeni eklediği* kırılmalar bloklar. |
| **Bağlam Bütçesi** | AST Slicer toplam bağlamı **4.000–6.000 token** bandında tutar (öncelikli kırpma: Sink > Source > Sınıf Alanları > Org Security Catalog > Golden Fix > DTO > Propagator > Learned Guidance). |
| **İzole LLM Oturumları** | `fp_adversary`, `code_fixer` ve `finding_validator` birbirinden bağımsız sohbet geçmişiyle (OpenAI-uyumlu uzak endpoint, `temperature=0.0`) çalışır. |
| **Salt Okunur Araç Kotası** | Yalnızca `get_symbol_body` ve `get_type_fields` araçları; oturum başına sert üst limit (varsayılan `max_tool_calls=3`). |
| **Satır Kayması Toleransı** | Fortify `dosya:satır` bilgisi kaymışsa Tree-sitter metot imzası + snippet hash ile bulanık hizalama (`fuzzy anchor`) uygulanır. |
| **Düzenleme Kapsam Kilidi** | `code_fixer` yalnızca AST slice içindeki `allowed_edit_ranges` alanlarına yama uygulayabilir; Diff-Auditor kapsam dışı değişikliği reddeder. |
| **Hata Döngüsü Devre Kesici** | Build/test geri besleme döngüsü en fazla 3 turdur; aynı derleme hata imzası üst üste 2 kez gelirse döngü kesilip `NEEDS_HUMAN` döner. |
| **Geri Dönülebilirlik** | Her değişiklik izole `git worktree` içinde koşar; ana dal asla kirlenmez. |
| **Idempotency & Concurrency** | SQLite `runs` tablosu aynı `repo + finding_key` için çakışan/mükerrer işlemleri kilitler ve izler. |

---

## 4. Katman Tasarımı

### Katman 1: Ingestion & Normalization Hub (`src/vul_agent/ingestion/`)
- **Jira Adapter:** Etkilenen repo/servis, CVE/Fortify ID ve hedef kapatma sürümlerini (`fixed_versions`) çeker.
- **Prisma Filter:** OS paketlerini (`deb`, `rpm`, `apk`, `os`, `alpine`, `debian`, `ubuntu`, `rhel`) eler; yalnızca uygulama bağımlılıklarını (`jar`, `java`, `npm`) normalize eder.
- **Fortify SSC REST & FPR Adapter:** `/ssc/api/v1` üzerinden aktif, suppressed olmayan, Critical/High öncelikli bulguları ve `/issueDetails/{id}` taint trace zincirlerini çeker; offline yedek olarak streaming `.fpr` (`audit.fvdl`) parser bulunur.
- **Sink Gruplama ve Yol Normalizasyonu:** Aynı Sink (`repo_relative_path:line:category`, gerekirse metot imzasıyla) noktasına ulaşan tüm Source izlerini tek `WorkOrder` altında toplar; mutlak/Windows/container yollarını repo köküne göre normalize eder.

### Katman 2: SCA Planner & OpenRewrite Engine (`src/vul_agent/sca/`)
- **Multi-Module Maven & Effective-POM Analizi:** Root parent ve alt modül `pom.xml` hiyerarşisini çıkarır.
- **OSV-Scanner Guided Remediation:** Offline OSV taraması + `--no-introduce` kontrolü ile en az değişiklikle en fazla CVE kapatan, sıfır yeni CVE üreten ROI planını hesaplar.
- **Nexus Gate:** Önerilen her hedef sürümü Nexus REST API'de doğrular; yoksa en yakın onaylı sürüme iner ya da `NEEDS_APPROVAL` depo onay talebi üretir.
- **Sıkı Yükseltme Hiyerarşisi:** `BOOT_PATCH` > `BOOT_MINOR` > `BOM_OVERRIDE` (aynı minor hattaki en güncel güvenli patch) > `EXCLUSION` (kullanılmayan alt modül — kaynak/bytecode kullanım taramasıyla teyitli) > `DOWNGRADE` (yalnızca 0 yeni CVE koşuluyla son çare).
- **Version Pinning Cleaner:** Parent Spring Boot BOM daha yüksek sürüme çıktığında `pom.xml` içindeki artık gereksiz veya eski manuel property/dependency version pin'lerini otomatik temizler.
- **OpenRewrite Uygulayıcı:** Planı deterministik OpenRewrite reçeteleri (ve offline XML AST eşdeğeri) ile uygular.

### Katman 3: Hybrid SAST Router & AST Context Builder (`src/vul_agent/sast/`)
- **Deterministik Router:** CWE-611 (XXE), CWE-330/338 (Weak RNG), CWE-614/1004 (Insecure Cookie) gibi mekanik bulguları LLM çağırmadan doğrudan Tree-sitter / OpenRewrite deterministik düzelticilerine yönlendirir.
- **Tree-sitter Java AST Slicer:** Taint zincirindeki Source + Sink metot gövdelerini, kullanılan sınıf alanlarını, ara Propagator kesitlerini ve ilgili DTO sınıflarını (validasyon anotasyonlarıyla) çıkarır.
- **Enjeksiyon & Bütçeleme:** Org Security Catalog YAML, SQLite CWE-eşleşmeli Golden Fix örneği ve Learned Guidance kuralları 4.000–6.000 token bütçesi içinde birleştirilir.

### Katman 4: Multi-Role Remote LLM Orchestrator (`src/vul_agent/llm/`)
- **Uzak OpenAI-Uyumlu İstemci:** `base_url`, `model`, `api_key_env`, özel CA sertifikası ve strict JSON çıktı ayrıştırma + Record/Replay fixture desteği.
- **3 İzole Rol:**
  1. `fp_adversary`: İstismar edilebilirliği sınar; ara katman temizliği/validasyonu varsa `FALSE_POSITIVE_DRAFT` üretir (kod değiştirmez).
  2. `code_fixer`: Yalnızca `CONFIRM` durumunda çalışır; kesin eşleşmeli JSON `SEARCH / REPLACE` veya `NEEDS_HUMAN` üretir; derleme/test hatasında en fazla 3 tur geri besleme alır (devre kesicili).
  3. `finding_validator`: Temiz oturumda yama sonrası dilimi denetler; açığın kapandığını ve yeni açık doğmadığını onaylar.

### Katman 5: Verification Sandbox & Guardrails (`src/vul_agent/verification/`)
- **İzole Git Worktree Sandbox:** Her iş emri kendi worktree dalında koşar.
- **Build & Test Döngüsü:** Yapılandırılabilir `JAVA_HOME` (JDK 17/21/24) ile `mvn test` çalıştırır, kısa hata özeti çıkarır.
- **Delta API & Classpath Uyumluluğu (SCA):** Yükseltme öncesi ve sonrası **JApiCmp** bytecode farkı + **Maven Enforcer `dependencyConvergence`** delta kıyası.
- **Offline Semgrep Mikro Re-Scan (SAST):** Yalnızca değişen Java dosyalarında yerel kurallarla (`rules/semgrep/java-security.yml`) öncesi/sonrası delta taraması.
- **Diff-Auditor:** `@SuppressWarnings` / `NOSONAR`, boş `catch` bloğu (Tree-sitter AST kontrolü), test/assertion silinmesi, allowlist dışı import, diff satır limiti ve `allowed_edit_ranges` ihlalini deterministik olarak engeller.

### Katman 6: Delivery, Targeted Test Plan & Learning Loop (`src/vul_agent/delivery/`)
- **Confidence Tiering:** `TIER_1` (Hazır PR), `TIER_2` (Draft PR + risk özeti), `TIER_3` (Jira/MR teknik yorumu veya `FALSE_POSITIVE_DRAFT` gerekçesi).
- **Hedefli Test Planı:** Etkilenen sınıf, Spring HTTP endpoint listesi, hedefli `mvn test -Dtest=...` komutları ve CVE/CWE'ye özel doğrulama adımları.
- **SQLite Öğrenme Hafızası:** Geliştirici ön-merge manuel düzeltmeleri `golden_fixes` havuzuna (tekrar sayısı >= 3 olanlar OpenRewrite reçete adayına), sık reddedilen bulgular `learned_guidance` tablosuna işlenir.

---

## 5. Test Korpusu, Tarayıcı Köprüsü ve A/B Değerlendirme Düzeneği

- **Sentetik Repo 1 (`benchmarks/repos/vuln-payments-boot2`):** Çok modüllü Spring Boot 2.7 Maven projesi — parent patch/minor, obsolete version pinning, kullanılmayan transitive exclusion, JApiCmp/Enforcer delta, Nexus eksik sürüm, önceden var olan Enforcer uyarısı (delta toleransı).
- **Sentetik Repo 2 (`benchmarks/repos/vuln-banking-boot3`):** Spring Boot 3.2 Maven projesi — XXE, Weak RNG, Insecure Cookie (deterministik), SQLi, Path Traversal, SSRF, Command Injection, Log Injection, çoklu Source→Tek Sink, satır kaymalı (line-drifted) Fortify raporu, 2 kasıtlı False Positive (validasyon/katalog sanitizer), `NEEDS_HUMAN` iş mantığı IDOR açığı.
- **Açık Kaynak Repo Desteği (`benchmarks/fetch_oss_repos.py`):** Gerçek açık kaynak zafiyetli Java/Spring Boot repolarını indirip yerel tarayıcı köprüsünden geçiren araç.
- **Tarayıcı Köprüsü (`scanner_bridge.py`):** Gerçek `osv-scanner` / `trivy` → Prisma JSON + Jira fixture; gerçek `semgrep` → Fortify `.fpr` (`audit.fvdl`) + SSC REST payload.
- **Ablasyon Matrisi (`eval_harness.py`):**
  1. `deterministic_only` (LLM kapalı — salt deterministik taban çizgisi)
  2. `llm_naive_full_file` (AST slicer, adversary, golden fix, diff-auditor kapalı — klasik LLM tabanı)
  3. `hybrid_no_adversary` (AST slicer + diff-auditor açık, `fp_adversary` kapalı)
  4. `hybrid_full_no_learning` (3 rol + AST slicer + guardrails açık, Golden Fix / Learned Guidance kapalı)
  5. `hybrid_full_with_learning` (tam mimari: Golden Fix + Learned Guidance + tüm guardrails açık)
- **Ölçülen Metrikler:** SCA plan doğruluğu, 0-yeni-CVE oranı, SAST true-positive fix oranı, derleme/test geçiş oranı, FP precision/recall, Diff-Auditor yakalama oranı, Tier 1/2/3 dağılımı, ortalama token/çağrı/süre.
