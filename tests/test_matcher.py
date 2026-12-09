"""Keşif kuralları: her kural için pozitif ve negatif örnekler."""

import pytest

from app.matching.loader import build_matcher
from app.matching.matcher import Matcher, Reason, Rules, Watchlist
from app.matching.normalize import normalize


@pytest.fixture(scope="module")
def m() -> Matcher:
    return build_matcher(with_db=False)


def rules_of(m: Matcher, name: str) -> set[str]:
    return {r.rule for r in m.match(name).reasons}


# ------------------------------------------------------------------ normalizasyon
@pytest.mark.parametrize("raw,expected", [
    ("KAYSERİ-Destek.COM", "kayseri-destek"),
    ("*.kayseri-yardim.online.", "kayseri-yardim"),
    ("https://www.kayseri-basvuru.site/form?x=1", "kayseri-basvuru"),
    ("kаyseri.com", "kayseri"),               # Kiril 'а'
    ("ҡayserі-destek.com", "ҡayseri-destek"),  # Kiril і katlanır
    ("büyükkılıç-destek.net", "buyukkilic-destek"),
])
def test_normalize_searchable(raw, expected):
    assert normalize(raw).searchable == expected


def test_normalize_idn_roundtrip():
    nd = normalize("kаyseri-yardim.site")
    assert nd.fqdn.startswith("xn--")
    assert nd.is_idn
    assert nd.homoglyph_chars == ("а",)
    assert normalize(nd.fqdn).searchable == "kayseri-yardim"


def test_normalize_turkish_chars_are_not_homoglyphs():
    assert normalize("kayseri-yardım.com").homoglyph_chars == ()


def test_normalize_registered_domain_multilevel_suffix():
    nd = normalize("basvuru.kayseri-destek.com.tr")
    assert nd.registered_domain == "kayseri-destek.com.tr"
    assert nd.suffix == "com.tr"
    assert nd.subdomain == "basvuru"


def test_normalize_leet_and_digit_variants():
    nd = normalize("k4yser1-destek.com")
    assert "kayseridestek" in nd.leet_variants
    assert "kyserdestek" in nd.variants  # rakamsız kompakt form


# ------------------------------------------------------------------ hariç tutma
@pytest.mark.parametrize("name", [
    "kayseri.bel.tr", "www.kayseri.bel.tr", "portal.kayseri.bel.tr", "*.kayseri.bel.tr",
    "kaski.gov.tr", "abone.kaski.gov.tr", "kayseriulasim.com.tr", "kayseri.gov.tr", "KAYSERI.BEL.TR.",
])
def test_official_domains_excluded(m, name):
    res = m.match(name)
    assert res.excluded and not res.is_candidate


@pytest.mark.parametrize("name", ["kayseri.bel.tr.evil.com", "kayseribel.tr", "kayseri-bel-tr.com",
                                  "fakekayseri.gov.tr.site"])
def test_official_lookalikes_not_excluded(m, name):
    res = m.match(name)
    assert res.excluded is None and res.is_candidate


def test_allowlist_excludes_subdomains():
    m = build_matcher(with_db=False)
    wl = Watchlist.from_dict({"official_domains": ["kayseri.bel.tr"], "strong_keywords": ["kayseri"],
                              "topics": ["destek"]}, extra_allowlist=["kayserispor.org"])
    m2 = Matcher(wl, m.rules)
    assert m2.match("www.kayserispor.org").excluded
    assert m2.match("kayserispor.org.destek.com").excluded is None


# ------------------------------------------------------------------ kurallar (pozitif / negatif)
CASES = {
    "strong_keyword": (["kayseri-destek.com", "kayserihaber.net", "basvuru.kayseri.site"],
                       ["google.com", "kayakturizm.com", "erciyesbank.com"]),
    "person_strong": (["memduhbuyukkilic-destek.net", "buyukkilic-yardim.com", "büyükkılıç.online"],
                      ["memduh-oto.com", "kilic-insaat.com", "buyukbakkal.com"]),
    "person_weak": (["memduh-kayseri.com"], ["kayseri-destek.com"]),
    "fuzzy_keyword": (["kayserl-destek.com", "kaysery-yardim.net", "buyukklic-yardim.com"],
                      ["kayseri-destek.com", "kayakci.com", "kaysmart.com"]),
    "official_label_reuse": (["kaski-fatura-odeme.com", "kaski-gov.online"],
                             ["kasko-teklif.com", "kayseri-destek.com"]),
    "weak_keyword": (["kayseri-buyuksehir-destek.com", "kbb-kayseri.net"], ["kayseri-destek.com", "kbbuzmani.com"]),
    "topic_with_anchor": (["kayseri-sosyalyardim.com", "kayseri-komur-yardimi.site", "kayseri-e-devlet.com"],
                          ["kayseri-haber.com", "destek-basvuru.online"]),
    "topic_with_weak": (["kbb-destek.com"], ["kbbuzmani.com", "kayseri-destek.com"]),
    "extra_topic": (["kayseri-destek-basvuru.com"], ["kayseri-destek.com"]),
    "official_mimic": (["kayseri-bel-gov.com", "kayseri-resmi.net"], ["kayseri-destek.com", "gov-destek.com"]),
    "homoglyph": (["kаyseri-yardim.site"], ["kayseri-yardım.com"]),
    "idn": (["kаyseri-yardim.site", "kayseri-yardım.com"], ["kayseri-yardim.com"]),
    "leet": (["k4yser1-basvuru.xyz", "kays3ri-destek.com"], ["kayseri-basvuru.xyz", "kayseri38.com"]),
    "suspicious_tld": (["kayseri-destek.online", "kayseri.xyz"], ["kayseri-destek.com", "destek.online"]),
}


@pytest.mark.parametrize("rule,positive", [(r, p) for r, (ps, _) in CASES.items() for p in ps])
def test_rule_positive(m, rule, positive):
    assert rule in rules_of(m, positive), m.match(positive).reasons_text


@pytest.mark.parametrize("rule,negative", [(r, n) for r, (_, ns) in CASES.items() for n in ns])
def test_rule_negative(m, rule, negative):
    assert rule not in rules_of(m, negative), m.match(negative).reasons_text


def test_sosyalyardim_counts_once(m):
    topics = [r.detail["topic"] for r in m.match("kayseri-sosyalyardim.com").reasons if "topic" in r.detail]
    assert topics == ["sosyalyardim"]


# ------------------------------------------------------------------ aday kararı / skor
@pytest.mark.parametrize("name,level", [
    ("kayseri-sosyalyardim-basvuru.online", {"Yüksek", "Kritik"}),
    ("kаyseri-yardim.site", {"Kritik"}),
    ("memduhbuyukkilic-destek.net", {"Yüksek", "Kritik"}),
    ("kayserispor.org", {"Düşük"}),
])
def test_levels(m, name, level):
    res = m.match(name)
    assert res.is_candidate and res.level in level, (res.score, res.reasons_text)


@pytest.mark.parametrize("name", [
    "belediye-yardim.com",         # Kayseri'ye bağ yok (kapsam dışı)
    "kbb-destek.com",              # belirsiz kısaltma + konu: tek başına aday değil
    "buyuksehir-kart-basvuru.com",
    "destek-basvuru.online",
    "kayserbau.de",                # yalnız bulanık benzerlik, eşik altı
    "google.com",
])
def test_not_candidates(m, name):
    assert not m.match(name).is_candidate, m.match(name).reasons_text


def test_extra_reason_makes_generator_hit_candidate(m):
    plain = m.match("kbb-destek.com")
    boosted = m.match("kbb-destek.com", [Reason("combosquat", 10, {"base": "kbb+destek"})])
    assert not plain.is_candidate and boosted.is_candidate


def test_score_capped_at_100(m):
    assert m.match("kаyseri-buyukkilic-sosyalyardim-basvuru-odeme-gov.online").score == 100


def test_weak_only_candidates_switch():
    base = build_matcher(with_db=False)
    rules = Rules.from_dict({**base.rules.__dict__, "weak_only_candidates": True})
    assert Matcher(base.wl, rules).match("belediye-yardim-basvuru.com").is_candidate


def test_reason_texts_are_turkish(m):
    texts = m.match("kayseri-destek.online").reasons_text
    assert "Korunan kelime: «kayseri»" in texts
    assert any("vaat" in t for t in texts)
