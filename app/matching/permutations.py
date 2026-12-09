"""Typosquat ve combosquat aday üreteçleri (dnstwist benzeri, bağımlılıksız)."""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from dataclasses import dataclass

# QWERTY (Türkçe Q klavye harf düzeni Latin harfler için aynıdır)
_ROWS = ["1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm"]


def _adjacency() -> dict[str, set[str]]:
    adj: dict[str, set[str]] = {}
    for r, row in enumerate(_ROWS):
        for c, ch in enumerate(row):
            near: set[str] = set()
            for dr in (-1, 0, 1):
                rr = r + dr
                if 0 <= rr < len(_ROWS):
                    for dc in (-1, 0, 1):
                        cc = c + dc
                        if (dr or dc) and 0 <= cc < len(_ROWS[rr]):
                            near.add(_ROWS[rr][cc])
            adj[ch] = near
    return adj


KEYBOARD = _adjacency()
ASCII_HOMOGLYPHS: dict[str, list[str]] = {
    "a": ["4"], "b": ["8", "d"], "e": ["3"], "g": ["9", "q"], "i": ["1", "l", "j"], "l": ["1", "i"],
    "m": ["rn", "nn"], "o": ["0"], "s": ["5", "z"], "t": ["7"], "u": ["v"], "w": ["vv"], "y": ["v"],
    "k": ["lc"], "c": ["e"], "n": ["m", "r"],
}
VOWELS = "aeiou"


@dataclass(frozen=True)
class Candidate:
    domain: str
    kind: str   # typosquat / combosquat
    base: str
    algo: str


def _valid_label(label: str) -> bool:
    return 0 < len(label) <= 63 and not label.startswith("-") and not label.endswith("-") and "--" not in label


def typo_variants(label: str) -> dict[str, str]:
    """etiket -> {varyant: algoritma}"""
    out: dict[str, str] = {}

    def add(v: str, algo: str) -> None:
        if v != label and _valid_label(v) and v not in out:
            out[v] = algo

    n = len(label)
    for i in range(n):
        add(label[:i] + label[i + 1:], "harf-eksiltme")
        add(label[:i] + label[i] + label[i:], "harf-tekrari")
        for ch in KEYBOARD.get(label[i], ()):
            add(label[:i] + ch + label[i + 1:], "klavye-komsu")
            add(label[:i] + ch + label[i:], "harf-ekleme")
            add(label[:i + 1] + ch + label[i + 1:], "harf-ekleme")
        for hg in ASCII_HOMOGLYPHS.get(label[i], ()):
            add(label[:i] + hg + label[i + 1:], "homoglif")
        if label[i] in VOWELS:
            for vw in VOWELS:
                add(label[:i] + vw + label[i + 1:], "unlu-degisimi")
        if i < n - 1:
            add(label[:i] + label[i + 1] + label[i] + label[i + 2:], "yer-degistirme")
        if 0 < i:
            add(label[:i] + "-" + label[i:], "tire-ekleme")
    return out


def typosquats(labels: Iterable[str], tlds: Iterable[str]) -> Iterator[Candidate]:
    tlds = list(tlds)
    for label in labels:
        variants = {label: "tld-degisimi", **typo_variants(label)}
        for variant, algo in variants.items():
            for tld in tlds:
                yield Candidate(f"{variant}.{tld}", "typosquat", label, algo)


def combosquats(anchors: Iterable[str], topics: Iterable[str], separators: Iterable[str],
                tlds: Iterable[str]) -> Iterator[Candidate]:
    tlds = list(tlds)
    topics = list(topics)
    seps = list(separators)
    seen: set[str] = set()
    for anchor in anchors:
        for topic in topics:
            for sep in seps:
                for label in (f"{anchor}{sep}{topic}", f"{topic}{sep}{anchor}"):
                    if not _valid_label(label):
                        continue
                    for tld in tlds:
                        dom = f"{label}.{tld}"
                        if dom not in seen:
                            seen.add(dom)
                            yield Candidate(dom, "combosquat", f"{anchor}+{topic}", "kombinasyon")
