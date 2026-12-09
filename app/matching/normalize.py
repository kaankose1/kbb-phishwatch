"""Alan adı normalizasyonu.

Hat: ham ad -> IDNA çözümü -> küçük harf -> kayıt edilebilir kısım (offline PSL)
     -> homoglif/confusable katlama -> Türkçe karakter katlama
     -> leet ve çok karakterli ikameler -> kompakt varyantlar
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from functools import lru_cache

import idna
import tldextract

# Yalnızca paketle gelen PSL kopyasını kullan, internete çıkma.
_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

# Latin harflere benzeyen Kiril/Yunan/özel karakterler (Unicode TR39 confusables alt kümesi)
CONFUSABLES: dict[str, str] = {
    # Kiril
    "а": "a", "в": "b", "е": "e", "ё": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "і": "i", "ї": "i", "ј": "j", "ԁ": "d", "һ": "h", "ѕ": "s", "ӏ": "l", "к": "k", "м": "m",
    "т": "t", "н": "h", "п": "n", "г": "r", "ԛ": "q", "ԝ": "w", "ү": "y", "ɡ": "g",
    # Yunan
    "α": "a", "β": "b", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o", "ρ": "p", "τ": "t",
    "υ": "u", "χ": "x", "γ": "y", "η": "n", "ω": "w",
    # Latin varyantları
    "ɑ": "a", "ł": "l", "ƚ": "l", "ɩ": "i", "ı": "i", "ȷ": "j", "ꞵ": "b", "ð": "d", "đ": "d",
    "ħ": "h", "ŀ": "l", "ø": "o", "ß": "ss", "æ": "ae", "œ": "oe",
}
# Türkçe'ye özgü olup homoglif saldırısı sayılmayacak karakterler
TURKISH_CHARS = set("çğıöşüâîû")

LEET_I: dict[str, str] = {"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "9": "g"}
LEET_L: dict[str, str] = {**LEET_I, "1": "l"}
MULTI_CHAR = (("rn", "m"), ("vv", "w"), ("cl", "d"))

_SEPARATORS = re.compile(r"[.\-_]")
_DIGITS = re.compile(r"\d")


@dataclass(frozen=True)
class NormalizedDomain:
    fqdn: str                 # ASCII (punycode) tam ad
    unicode_fqdn: str         # Unicode tam ad
    registered_domain: str    # ör. kayseri-destek.com (ASCII)
    suffix: str               # ör. com.tr
    label: str                # kayıt edilebilir etiket (katlanmış)
    subdomain: str            # alt alan kısmı (katlanmış, www hariç)
    searchable: str           # alt alan + etiket, katlanmış (soneki içermez)
    is_idn: bool
    homoglyph_chars: tuple[str, ...]
    variants: frozenset[str] = field(default_factory=frozenset)
    leet_variants: frozenset[str] = field(default_factory=frozenset)


def _to_unicode(name: str) -> str:
    labels = []
    for label in name.split("."):
        if label.startswith("xn--"):
            try:
                labels.append(idna.decode(label))
                continue
            except idna.IDNAError:
                try:
                    labels.append(label.encode("ascii").decode("idna"))
                    continue
                except UnicodeError:
                    pass
        labels.append(label)
    return ".".join(labels)


def _to_ascii(name: str) -> str:
    try:
        return idna.encode(name, uts46=True).decode("ascii")
    except idna.IDNAError:
        try:
            return name.encode("idna").decode("ascii")
        except UnicodeError:
            return name


def fold(text: str) -> str:
    """Homoglif + Türkçe karakter katlama. Sonuç yalnız [a-z0-9.-_] ve kalan karakterler."""
    text = unicodedata.normalize("NFKC", text).lower()
    text = "".join(CONFUSABLES.get(ch, ch) for ch in text)
    text = unicodedata.normalize("NFKD", text)
    return "".join(ch for ch in text if unicodedata.category(ch) != "Mn")


def _homoglyphs(text: str) -> tuple[str, ...]:
    text = unicodedata.normalize("NFKC", text).lower()
    return tuple(sorted({ch for ch in text if ch in CONFUSABLES and ch not in TURKISH_CHARS}))


def compact_variants(searchable: str) -> tuple[frozenset[str], frozenset[str]]:
    """(temel varyantlar, yalnız leet ile oluşan varyantlar) döndürür."""
    base = _SEPARATORS.sub("", searchable)
    plain = {base, _DIGITS.sub("", base)}
    for src, dst in MULTI_CHAR:
        if src in base:
            plain.add(base.replace(src, dst))
    leet: set[str] = set()
    if _DIGITS.search(base):
        for table in (LEET_I, LEET_L):
            leet.add("".join(table.get(ch, ch) for ch in base))
    plain.discard("")
    return frozenset(plain), frozenset(leet - plain)


def clean_name(raw: str) -> str:
    name = raw.strip().lower().rstrip(".")
    if "://" in name:
        name = name.split("://", 1)[1]
    name = name.split("/", 1)[0].split(":", 1)[0]
    while name.startswith("*."):
        name = name[2:]
    return name


@lru_cache(maxsize=200_000)
def normalize(raw: str) -> NormalizedDomain:
    name = clean_name(raw)
    unicode_fqdn = _to_unicode(name)
    fqdn = _to_ascii(unicode_fqdn) if not name.isascii() else name
    ext = _EXTRACT(fqdn)
    suffix = ext.suffix
    registered = ext.top_domain_under_public_suffix if hasattr(ext, "top_domain_under_public_suffix") \
        else ext.registered_domain
    registered = registered or fqdn

    u_ext = _EXTRACT(unicode_fqdn) if unicode_fqdn != fqdn else ext
    label = fold(u_ext.domain)
    sub_parts = [p for p in u_ext.subdomain.split(".") if p and p != "www"]
    subdomain = fold(".".join(sub_parts))
    searchable = f"{subdomain}.{label}" if subdomain else label

    variants, leet = compact_variants(searchable)
    return NormalizedDomain(
        fqdn=fqdn,
        unicode_fqdn=unicode_fqdn,
        registered_domain=registered,
        suffix=suffix,
        label=label,
        subdomain=subdomain,
        searchable=searchable,
        is_idn="xn--" in fqdn,
        homoglyph_chars=_homoglyphs(unicode_fqdn),
        variants=variants,
        leet_variants=leet,
    )


def registrable_label(domain: str) -> str:
    """resmi alan adı için etiket: kayseri.bel.tr -> kayseri"""
    return fold(_EXTRACT(clean_name(domain)).domain)


def is_under(fqdn: str, parent: str) -> bool:
    parent = clean_name(parent)
    return fqdn == parent or fqdn.endswith("." + parent)
