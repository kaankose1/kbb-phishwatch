# Kural ekleme rehberi (Faz 1 – alan adı keşfi)

Keşif puanı **açıklanabilir** ve **kural tabanlıdır**: her aday için hangi kuralın kaç puan verdiği panelde
"Neden yakalandı?" bölümünde görünür. Kodu değiştirmeden iki dosyayla yönetilir:

- `config/watchlist.yaml` – *ne* aranacak (kelimeler, kişiler, resmi alan adları)
- `config/discovery_rules.yaml` – *ne kadar* puan verilecek (ağırlıklar, eşikler)

Değişiklikten sonra: `docker compose restart worker beat collector-ct api`

## 1. Normalizasyon (kurallar neyin üzerinde çalışır?)

Alan adı önce şu adımlardan geçer, kurallar sonuçtaki **varyantlar** üzerinde aranır:

| Adım | Örnek |
|---|---|
| Küçük harf, `*.`, `www.`, URL temizliği | `https://WWW.Kayseri-Destek.com/x` → `kayseri-destek.com` |
| IDN/punycode çözümü | `xn--kyseri-yardim-w1k.site` → `kаyseri-yardim.site` |
| Homoglif katlama (Kiril/Yunan) | `kаyseri` (Kiril а) → `kayseri` |
| Türkçe karakter katlama | `büyükkılıç` → `buyukkilic` |
| Soneki atma (PSL) | `basvuru.kayseri-destek.com.tr` → `basvuru.kayseri-destek` |
| Kompakt form (nokta/tire yok) | `kayseridestek` |
| Rakamsız form | `k4yser1destek` → `kyserdestek` |
| Leet (ayrı işaretlenir) | `k4yser1destek` → `kayseridestek` / `kayserldestek` |
| Çok karakterli ikame | `rn`→`m`, `vv`→`w`, `cl`→`d` |

Kelimeleri YAML'a **normalize edilmiş hâliyle** yazın: küçük harf, Türkçe karaktersiz, tiresiz (`edevlet`, `sosyalyardim`).

## 2. Kurallar

| Kural | Ne zaman tetiklenir | Varsayılan |
|---|---|---|
| `strong_keyword` | `strong_keywords` listesinden biri geçiyor | 30 |
| `person_strong` | kişinin `strong` belirteçlerinden biri geçiyor | 40 |
| `person_weak` | kişinin yalnız `weak` belirteci geçiyor ("memduh") | 10 |
| `fuzzy_keyword` | güçlü kelime/kişi adı 1 harf farkla geçiyor (`kayserl`, `buyukklic`) – ≥6 harfli kelimeler | 25 |
| `official_label_reuse` | resmi alan adının etiketi (`kaski`) başka bir alan adında | 30 |
| `weak_keyword` | `kbb`, `buyuksehir`, `belediye`, `erciyes` (güçlü bağ ya da konu kelimesiyle) | 10 |
| `topic_with_anchor` | güçlü bağ + konu kelimesi (`kayseri` + `destek`) | 35 |
| `topic_with_weak` | yalnız zayıf kelime + konu kelimesi | 20 |
| `extra_topic` | her ek konu kelimesi (en fazla 2) | 5 |
| `official_mimic` | `gov`, `govtr`, `beltr`, `resmi` | 10 |
| `homoglyph` | Kiril/Yunan benzeri karakter (Türkçe karakterler sayılmaz) | 15 |
| `idn` | punycode alan adı | 5 |
| `leet` | eşleşme yalnız rakam ikamesiyle oluştu | 5 |
| `suspicious_tld` | `suspicious_tlds` listesindeki uzantı | 5 |
| `typosquat` / `combosquat` | üreteçten gelip DNS'te kayıtlı çıktı | 20 / 10 |
| `manual` | panelden elle eklendi (eşik aranmaz) | 0 |

**Aday kararı:** `skor ≥ min_candidate_score` (30) **ve** güçlü bir bağ var (kayseri / kişi adı / bulanık eşleşme /
resmi etiket) – ya da üreteç/manuel kaynaklı. `weak_only_candidates: true` yapılırsa bağ şartı kalkar
(kapsam dışı belediyeler de gelir; önerilmez).

**Seviyeler:** `levels` altında (Düşük 0, Orta 45, Yüksek 65, Kritik 85). Skor 100 ile sınırlıdır.

## 3. Sık yapılan değişiklikler

**Yeni konu kelimesi** (ör. "bayram yardımı" kampanyası):
```yaml
# watchlist.yaml
topics:
  - bayram
  - bayramyardimi
```

**Yeni korunan kişi:**
```yaml
persons:
  - name: "Ad Soyad"
    strong: [adsoyad, soyad]   # soyad ayırt ediciyse
    weak: [ad]                 # yaygın ad: yalnız destekleyici
```

**Gürültülü bir kelimenin etkisini azaltmak:** `strong_keywords`'ten `weak_keywords`'e taşıyın.

**Belirli bir meşru siteyi susturmak:** paneldeki *Yanlış Pozitif → beyaz listeye ekle* (alt alan adlarıyla birlikte
hariç tutulur) veya `watchlist.yaml > allowlist`.

**Ağırlık değişikliği:** `discovery_rules.yaml` içinde değeri değiştirin ve `version` değerini 1 artırın; mevcut
adaylar bir sonraki görüldüklerinde yeni sürümle yeniden puanlanır.

## 4. Test etmeden yayınlamayın

Her kural için `tests/test_matcher.py > CASES` sözlüğüne en az bir **pozitif** ve bir **negatif** örnek ekleyin:

```python
"topic_with_anchor": (["kayseri-bayramyardimi.com"], ["kayseri-haber.com"]),
```

Çalıştırın: `docker compose --profile test run --rm test` (veya yerelde `pytest -q tests/test_matcher.py`).

Hızlı deneme (sunucuda):
```bash
docker compose exec api python -c "
from app.matching.loader import build_matcher
r = build_matcher().match('kayseri-bayramyardimi.online'); print(r.score, r.level, r.reasons_text)"
```
