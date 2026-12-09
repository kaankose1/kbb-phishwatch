"""Açıklanabilir, kural tabanlı alan adı eşleştirme ve puanlama."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from rapidfuzz import fuzz
from rapidfuzz.distance import Levenshtein

from app.matching.normalize import NormalizedDomain, is_under, normalize, registrable_label


@dataclass(frozen=True)
class Person:
    name: str
    strong: tuple[str, ...]
    weak: tuple[str, ...]


@dataclass
class Watchlist:
    official_domains: list[str]
    allowlist: list[str]
    strong_keywords: list[str]
    weak_keywords: list[str]
    persons: list[Person]
    topics: list[str]
    official_mimic_tokens: list[str]
    suspicious_tlds: list[str]
    official_labels: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: dict[str, Any], extra_allowlist: Iterable[str] = ()) -> Watchlist:
        persons = [
            Person(p["name"], tuple(p.get("strong", [])), tuple(p.get("weak", [])))
            for p in data.get("persons", [])
        ]
        wl = cls(
            official_domains=[d.lower() for d in data.get("official_domains", [])],
            allowlist=[d.lower() for d in (data.get("allowlist") or [])] + [d.lower() for d in extra_allowlist],
            strong_keywords=list(data.get("strong_keywords", [])),
            weak_keywords=list(data.get("weak_keywords", [])),
            persons=persons,
            topics=list(data.get("topics", [])),
            official_mimic_tokens=list(data.get("official_mimic_tokens", [])),
            suspicious_tlds=[t.lower().lstrip(".") for t in data.get("suspicious_tlds", [])],
        )
        wl.official_labels = sorted({registrable_label(d) for d in wl.official_domains})
        return wl


@dataclass
class Rules:
    version: int
    min_candidate_score: int
    weak_only_candidates: bool
    weights: dict[str, int]
    limits: dict[str, int]
    fuzzy: dict[str, int]
    levels: dict[str, int]

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Rules:
        return cls(
            version=int(data.get("version", 1)),
            min_candidate_score=int(data.get("min_candidate_score", 30)),
            weak_only_candidates=bool(data.get("weak_only_candidates", False)),
            weights=dict(data.get("weights", {})),
            limits=dict(data.get("limits", {})),
            fuzzy=dict(data.get("fuzzy", {})),
            levels=dict(data.get("levels", {"Düşük": 0})),
        )

    def w(self, name: str) -> int:
        return int(self.weights.get(name, 0))

    def level_for(self, score: int) -> str:
        level = "Düşük"
        for name, threshold in sorted(self.levels.items(), key=lambda kv: kv[1]):
            if score >= threshold:
                level = name
        return level


@dataclass(frozen=True)
class Reason:
    rule: str
    weight: int
    detail: dict[str, Any]

    def text(self) -> str:
        return REASON_TEXT.get(self.rule, self.rule).format(**self.detail)


REASON_TEXT = {
    "strong_keyword": "Korunan kelime: «{keyword}»",
    "person_strong": "Korunan kişi adı: {person} («{token}»)",
    "person_weak": "Kişi adı parçası: {person} («{token}»)",
    "fuzzy_keyword": "Benzer yazım: «{found}» ≈ «{keyword}» (mesafe {distance})",
    "official_label_reuse": "Resmi alan adı etiketi kullanılmış: «{label}»",
    "weak_keyword": "Zayıf kelime: «{keyword}»",
    "topic_with_anchor": "Kurum/kişi + vaat kelimesi: «{topic}»",
    "topic_with_weak": "Zayıf kelime + vaat kelimesi: «{topic}»",
    "extra_topic": "Ek vaat kelimesi: «{topic}»",
    "official_mimic": "Resmi kurum taklidi belirteci: «{token}»",
    "homoglyph": "Benzer görünümlü (homoglif) karakter: {chars}",
    "idn": "Uluslararası alan adı (punycode): {unicode}",
    "leet": "Rakam ikamesiyle eşleşme (leet): «{variant}»",
    "suspicious_tld": "Şüpheli uzantı: .{tld}",
    "typosquat": "Typosquat üreteci: {base} → {algo}",
    "combosquat": "Combosquat üreteci: {base}",
    "manual": "Manuel eklendi: {note}",
}


@dataclass
class MatchResult:
    domain: NormalizedDomain
    score: int
    level: str
    reasons: list[Reason]
    excluded: str | None
    is_candidate: bool

    @property
    def reasons_text(self) -> list[str]:
        return [r.text() for r in self.reasons]


class Matcher:
    def __init__(self, watchlist: Watchlist, rules: Rules):
        self.wl = watchlist
        self.rules = rules
        self._fuzzy_targets = self._build_fuzzy_targets()

    def _build_fuzzy_targets(self) -> list[tuple[str, str | None]]:
        min_len = int(self.rules.fuzzy.get("min_keyword_length", 6))
        targets: list[tuple[str, str | None]] = [(k, None) for k in self.wl.strong_keywords if len(k) >= min_len]
        for p in self.wl.persons:
            targets += [(t, p.name) for t in p.strong if len(t) >= min_len]
        return targets

    # ------------------------------------------------------------------ hariç tutma
    def exclusion(self, nd: NormalizedDomain) -> str | None:
        for official in self.wl.official_domains:
            if is_under(nd.fqdn, official):
                return f"resmi alan adı ({official})"
        for allowed in self.wl.allowlist:
            if is_under(nd.fqdn, allowed):
                return f"beyaz liste ({allowed})"
        return None

    # ------------------------------------------------------------------ eşleştirme
    def match(self, raw: str, extra_reasons: Iterable[Reason] = ()) -> MatchResult:
        nd = normalize(raw)
        excluded = self.exclusion(nd)
        if excluded:
            return MatchResult(nd, 0, "Düşük", [], excluded, False)

        r = self.rules
        reasons: list[Reason] = []
        plain = nd.variants
        all_variants = plain | nd.leet_variants

        def find(token: str) -> tuple[bool, str | None]:
            """(bulundu mu, yalnız leet varyantında bulunduysa o varyant)"""
            if any(token in v for v in plain):
                return True, None
            for v in nd.leet_variants:
                if token in v:
                    return True, v
            return False, None

        leet_hits: set[str] = set()
        anchor = False

        for kw in self.wl.strong_keywords:
            ok, lv = find(kw)
            if ok:
                reasons.append(Reason("strong_keyword", r.w("strong_keyword"), {"keyword": kw}))
                anchor = True
                if lv:
                    leet_hits.add(lv)

        for person in self.wl.persons:
            hit = False
            for tok in person.strong:
                ok, lv = find(tok)
                if ok:
                    reasons.append(Reason("person_strong", r.w("person_strong"),
                                          {"person": person.name, "token": tok}))
                    anchor = hit = True
                    if lv:
                        leet_hits.add(lv)
                    break
            if not hit:
                for tok in person.weak:
                    if find(tok)[0]:
                        reasons.append(Reason("person_weak", r.w("person_weak"),
                                              {"person": person.name, "token": tok}))
                        break

        # Bulanık eşleşme: yalnız tam eşleşme yoksa
        exact_tokens = {d.get("keyword") or d.get("token") for d in (x.detail for x in reasons)}
        for target, person_name in self._fuzzy_targets:
            if target in exact_tokens:
                continue
            if person_name and any(x.rule == "person_strong" and x.detail["person"] == person_name
                                   for x in reasons):
                continue
            found = self._fuzzy_find(target, all_variants)
            if found:
                window, dist = found
                reasons.append(Reason("fuzzy_keyword", r.w("fuzzy_keyword"),
                                      {"found": window, "keyword": target, "distance": dist}))
                anchor = True

        for label in self.wl.official_labels:
            if len(label) < 5 or any(kw in label for kw in self.wl.strong_keywords):
                continue
            if find(label)[0]:
                reasons.append(Reason("official_label_reuse", r.w("official_label_reuse"), {"label": label}))
                anchor = True

        weak_found = [kw for kw in self.wl.weak_keywords if find(kw)[0]]

        topics_found = [t for t in self.wl.topics if find(t)[0]]
        # "sosyalyardim" bulunduysa içindeki "yardim"ı ayrıca sayma
        topics_found = [t for t in topics_found
                        if not any(t != o and t in o for o in topics_found)]

        if anchor:
            for kw in weak_found[: r.limits.get("weak_keyword_max", 2)]:
                reasons.append(Reason("weak_keyword", r.w("weak_keyword"), {"keyword": kw}))
        if topics_found and (anchor or weak_found):
            if not anchor:
                for kw in weak_found[: r.limits.get("weak_keyword_max", 2)]:
                    reasons.append(Reason("weak_keyword", r.w("weak_keyword"), {"keyword": kw}))
            rule = "topic_with_anchor" if anchor else "topic_with_weak"
            reasons.append(Reason(rule, r.w(rule), {"topic": topics_found[0]}))
            for t in topics_found[1: 1 + r.limits.get("extra_topic_max", 2)]:
                reasons.append(Reason("extra_topic", r.w("extra_topic"), {"topic": t}))

        has_signal = anchor or (weak_found and topics_found)
        if has_signal:
            for tok in self.wl.official_mimic_tokens:
                if find(tok)[0]:
                    reasons.append(Reason("official_mimic", r.w("official_mimic"), {"token": tok}))
                    break
            if nd.homoglyph_chars:
                reasons.append(Reason("homoglyph", r.w("homoglyph"),
                                      {"chars": " ".join(nd.homoglyph_chars)}))
            if nd.is_idn:
                reasons.append(Reason("idn", r.w("idn"), {"unicode": nd.unicode_fqdn}))
            if leet_hits:
                reasons.append(Reason("leet", r.w("leet"), {"variant": sorted(leet_hits)[0]}))
            tld = nd.suffix.rsplit(".", 1)[-1] if nd.suffix else ""
            if tld in self.wl.suspicious_tlds:
                reasons.append(Reason("suspicious_tld", r.w("suspicious_tld"), {"tld": tld}))

        extra = list(extra_reasons)
        reasons.extend(extra)
        score = min(100, sum(x.weight for x in reasons))
        # Kurum odaklı kapsam: güçlü bir bağ (kelime/kişi/resmi etiket) yoksa aday sayılmaz,
        # ancak üreteç/manuel kaynaklı ek gerekçe varsa skora göre karar verilir.
        eligible = anchor or bool(extra) or r.weak_only_candidates
        return MatchResult(
            domain=nd,
            score=score,
            level=r.level_for(score),
            reasons=reasons,
            excluded=None,
            is_candidate=bool(reasons) and eligible and score >= r.min_candidate_score,
        )

    def _fuzzy_find(self, target: str, variants: Iterable[str]) -> tuple[str, int] | None:
        max_d = int(self.rules.fuzzy.get("max_distance", 1))
        n = len(target)
        best: tuple[str, int] | None = None
        for v in variants:
            # Hızlı ön filtre (C ile yazılmış)
            if fuzz.partial_ratio(target, v, score_cutoff=80) == 0:
                continue
            sizes = sorted(range(max(1, n - max_d), n + max_d + 1), key=lambda x: abs(x - n))
            for size in sizes:
                for i in range(0, len(v) - size + 1):
                    window = v[i: i + size]
                    d = Levenshtein.distance(window, target, score_cutoff=max_d)
                    if 0 < d <= max_d and (best is None or d < best[1]):
                        best = (window, d)
        return best
