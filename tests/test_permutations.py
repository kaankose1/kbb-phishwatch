from app.matching.loader import build_matcher
from app.matching.permutations import combosquats, typo_variants, typosquats


def test_typo_algorithms_present():
    v = typo_variants("kayseri")
    assert v["kayser"] == "harf-eksiltme"
    assert v["kaysseri"] == "harf-tekrari"
    assert v["kyaseri"] == "yer-degistirme"
    assert v["kayserl"] in {"klavye-komsu", "homoglif"}
    assert v["kay-seri"] == "tire-ekleme"
    assert "k4yseri" in v
    assert "kayseri" not in v


def test_typo_variants_are_valid_labels():
    for label in typo_variants("kayseri"):
        assert label and not label.startswith("-") and not label.endswith("-") and "--" not in label


def test_typosquats_include_tld_swap():
    doms = {c.domain: c for c in typosquats(["kayseri"], ["com", "com.tr"])}
    assert doms["kayseri.com"].algo == "tld-degisimi"
    assert "kayserl.com.tr" in doms


def test_combosquats():
    doms = {c.domain for c in combosquats(["kayseri"], ["destek"], ["", "-"], ["com"])}
    assert doms == {"kayseridestek.com", "destekkayseri.com", "kayseri-destek.com", "destek-kayseri.com"}


def test_all_combosquats_are_candidates():
    m = build_matcher(with_db=False)
    for c in combosquats(["kayseri", "buyukkilic"], ["destek", "yardim", "basvuru"], ["", "-"], ["com", "online"]):
        assert m.match(c.domain).is_candidate, c.domain
