# KBB Sahte Alan Adı İzleme (PhishWatch)

Kayseri Büyükşehir Belediyesi ve yöneticilerinin adını kullanan sahte (oltalama / "sosyal yardım" dolandırıcılığı)
alan adlarını **mümkün olan en erken anda** yakalayan, zenginleştiren ve analiste sunan kurum içi sistem.

> **Durum: Faz 1** – CT log + typosquat/combosquat keşfi, normalize/eşleştirme, pasif zenginleştirme,
> PostgreSQL kaydı ve analist paneli. Sitelere HTTP isteği **atılmaz** (güvenli tarayıcı Faz 2'de gelecek).

---

## Hızlı kurulum (tek komut)

Gereksinim: Linux sunucu, **Docker Engine 24+** ve **Docker Compose v2** (`docker compose`). İnternete çıkış
(HTTPS 443, DNS 53, WHOIS 43).

```bash
git clone <depo-adresi> kbb-phishwatch
cd kbb-phishwatch
./kurulum.sh
```

Betik:
1. `.env` dosyasını oluşturur, tüm gizli değerleri (veritabanı/Redis parolası, oturum anahtarı) rastgele üretir,
2. panelin nereden erişileceğini sorar (yalnız sunucu / kurum içi IP),
3. panel parolası ve **iki adımlı doğrulama (TOTP)** anahtarı üretir,
4. imajları derleyip tüm servisleri başlatır ve panel adresi + giriş bilgilerini ekrana yazar.

Doğrulama anahtarını Google/Microsoft Authenticator'a ekleyin (sunucuda `qrencode` kuruluysa karekod gösterilir).

| İşlem | Komut |
|---|---|
| Durum | `docker compose ps` |
| Loglar | `docker compose logs -f worker collector-ct` |
| Durdur / başlat | `docker compose stop` / `docker compose up -d` |
| Güncelle | `git pull && ./kurulum.sh` |
| Parolayı / 2FA'yı yenile | `./kurulum.sh --sifirla` |
| Testler | `docker compose --profile test run --rm test` |
| Yedek | `docker compose exec postgres pg_dump -U phishwatch phishwatch > yedek.sql` |

Panel yalnız `PANEL_BIND` adresinde dinler (varsayılan `127.0.0.1`). Yalnız sunucudan erişim seçtiyseniz:
`ssh -L 8080:127.0.0.1:8080 kullanici@sunucu` → tarayıcıda `http://127.0.0.1:8080`.

---

## Mimari

```mermaid
flowchart LR
  subgraph EGRESS["egress ağı (yalnız internete çıkış)"]
    CS[certstream-server-go<br/>CT log akışı]
    UB[unbound<br/>yerel DNS çözümleyici]
    COL[collector-ct<br/>canlı CT istemcisi]
    WK[worker<br/>crt.sh · typo/combosquat · NRD<br/>DNS · ASN · RDAP/WHOIS · TLS]
  end
  subgraph CORE["core ağı (internal: internete çıkış yok)"]
    PG[(PostgreSQL 16<br/>+ pg_trgm)]
    RD[(Redis<br/>kuyruk)]
    BT[celery beat<br/>zamanlayıcı]
    API[FastAPI panel]
  end
  CS -- websocket --> COL
  COL -- aday --> RD
  BT -- periyodik görev --> RD
  RD --> WK
  WK --> PG
  COL --> PG
  API --> PG
  WK -. DNS .-> UB
  ANALIST((Analist)) -- "PANEL_BIND:8080<br/>parola + TOTP" --> API
```

### Akış
1. **Keşif**: Her kaynak bağımsız bir *collector*'dır ve `config/collectors.yaml` dosyasından açılıp kapatılır.
   | Collector | Ne yapar | Sıklık |
   |---|---|---|
   | `ct_stream` | Kendi certstream sunucumuzdan tüm CT loglarını gerçek zamanlı dinler | sürekli |
   | `crtsh` | crt.sh'te `%kayseri%`, `%buyukkilic%` sorguları (son 3 gün) | 60 dk |
   | `permutations` | ~25.000 typosquat + combosquat adayı üretir, yerel unbound ile çözümler; kayıtlı olanları aday yapar | 6 saat |
   | `nrd_files` | `data/nrd/` klasörüne bırakılan NRD listelerini işler (adaptör arayüzü hazır) | 60 dk |
   | manuel | Panelden "Manuel ekle" (ihbarlar) | – |
2. **Eşleştirme** (`app/matching`): IDN/punycode çözümü → homoglif + Türkçe karakter katlama → leet (0→o, 1→i/l)
   → kompakt varyantlar → kural tabanlı, açıklanabilir puan (0–100) + seviye (Düşük/Orta/Yüksek/Kritik).
   Resmi alan adları ve beyaz liste puanlamadan önce hariç tutulur. Her adayın **"neden yakalandı"** gerekçesi saklanır.
3. **Zenginleştirme** (`app/enrich`, pasif): A/AAAA/MX/NS/CNAME (değişiklik geçmişiyle), IP → ASN/hosting/ülke
   (Team Cymru DNS), RDAP (gTLD) / WHOIS (.tr dahil) → kayıt tarihi, kayıt firması, abuse e-posta; sertifika
   (CT verisi + yalnız TLS el sıkışması). Aynı IP/NS/MX/sertifika/kayıt firması **pivot** olarak ilişkilendirilir.
4. **Panel**: liste (skor/kaynak/durum/tarih filtresi, benzerlik araması), detay (gerekçeler, DNS geçmişi, WHOIS,
   sertifikalar, ilişkili alan adları, görülme kayıtları), durum akışı, beyaz liste, denetim kaydı.

### Durum akışı
`Yeni → İnceleniyor → Doğrulandı (Sahte) / Yanlış Pozitif → Bildirildi → Kapandı`
Yanlış pozitif işaretlenirken kayıt edilebilir alan adı tek tıkla beyaz listeye eklenebilir.

---

## Yapılandırma

| Dosya | İçerik |
|---|---|
| `config/watchlist.yaml` | Resmi alan adları (beyaz liste), korunan kelimeler, korunan kişi (Memduh Büyükkılıç), konu kelimeleri, şüpheli TLD'ler |
| `config/discovery_rules.yaml` | Kural ağırlıkları, aday eşiği, seviye eşikleri – bkz. [docs/kural_rehberi.md](docs/kural_rehberi.md) |
| `config/collectors.yaml` | Kaynakların açılıp kapanması, aralıklar, crt.sh sorguları, typo/combosquat etiketleri ve TLD'ler |
| `.env` | Gizli değerler ve panel ayarları (`kurulum.sh` üretir, izinleri 600) |

`config/` klasörü konteynerlere salt-okunur bağlanır; değişiklik sonrası:
`docker compose restart worker beat collector-ct api`

**Kapsam:** Yalnız Kayseri Büyükşehir Belediyesi. "belediye-yardim.com" gibi Kayseri'ye özgü bağ (kayseri / kişi adı /
resmi etiket) içermeyen alan adları aday yapılmaz (`weak_only_candidates: false`).

Resmi alan adları: `kayseri.bel.tr`, `kaski.gov.tr`, `kayseriulasim.com.tr`, `kayseri.gov.tr` (+ tüm alt alan adları).

---

## Güvenlik

- **Ağ ayrımı:** veritabanı, Redis, zamanlayıcı `internal` ağda (internete çıkış yok). İnternete yalnız
  collector/worker/DNS/certstream çıkar. Panel yalnız `PANEL_BIND` adresinde yayınlanır.
- **Pasif çalışma:** Faz 1'de hedef sitelere HTTP isteği yok. TLS el sıkışması yalnız **genel (public) IP'lere**
  yapılır; iç/özel IP'ye çözümlenen alan adlarına bağlanılmaz. unbound, kötü niyetli NS kayıtlarıyla iç ağa
  sorgu gönderilmesini engeller (`do-not-query-address`).
- **Konteynerler:** root olmayan kullanıcı, salt-okunur dosya sistemi, `cap_drop: ALL`, `no-new-privileges`, bellek sınırı.
- **Panel:** tek kullanıcı, parola + TOTP, 15 dakikada 5 hatalı denemede engelleme, CSRF koruması, `SameSite=Strict`
  oturum çerezi, sıkı CSP (harici script/CDN yok), tüm işlemler denetim kaydında.
- **Gizli bilgiler** `.env`'de (git'e girmez). Panel önüne HTTPS ters vekil koyarsanız `COOKIE_SECURE=true` yapın.
- **Docker ve yerel ağ:** Docker köprü ağları varsayılan olarak sunucunun bağlı olduğu LAN'a yönlendirme yapabilir.
  Faz 2'deki tarayıcıdan önce `egress` alt ağından (172.30.20.0/24) RFC1918 hedeflerine çıkışı `DOCKER-USER`
  zincirinde engelleyin (Faz 2'de betik olarak gelecek).
- Bağımlılık taraması: `docker compose --profile test run --rm test pip-audit -r requirements.txt`

---

## Geliştirme

```bash
python3.12 -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
pytest -q                     # birim testleri (veritabanı gerektirmez)
TEST_DATABASE_URL=postgresql+psycopg://user:pass@localhost/phishwatch_test pytest -q   # + entegrasyon
ruff check app tests
```

Dizin yapısı:
```
app/matching/   normalize.py · matcher.py (kurallar) · permutations.py (typo/combosquat) · loader.py
app/collectors/ base.py (Collector arayüzü) · certstream.py · sources.py (crt.sh, permütasyon, NRD) · parsers.py
app/enrich/     lookups.py (DNS, ASN, RDAP, WHOIS, TLS) · service.py (kayıt + pivot/ilişki)
app/web/        main.py (panel) · auth.py · templates/
app/tasks/      Celery uygulaması ve zamanlanmış görevler
migrations/     Alembic
tests/          130 test (kurallar için pozitif/negatif örnekler, ayrıştırıcılar, DB ve panel entegrasyonu)
```

Şema değişikliği: `alembic revision -m "aciklama"` ile yeni sürüm ekleyin (ilk sürüm `0001` modellerden üretilir;
ilk değişiklikten önce 0001'i o anki şemanın sabit kopyasına çevirin).

## Yol haritası
- **Faz 2:** İzole Playwright tarayıcı (ekran görüntüsü, HTML, formlar), içerik analizi ve risk skoru (IBAN, TC/kart
  alanları, Telegram bot), Türkçe OCR, e-posta/webhook uyarıları
- **Faz 3:** Logo/görsel benzerlik (pHash), yeniden tarama ve değişiklik tespiti, kampanya gruplama
- **Faz 4:** Delil paketi (SHA-256 manifest), USOM/registrar/hosting/banka bildirim şablonları, raporlama, NRD feed adaptörleri
