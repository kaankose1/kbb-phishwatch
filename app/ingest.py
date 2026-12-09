"""Adayı veritabanına işler: eşleştir -> domain upsert -> gerekçeler -> görülme kaydı -> sertifika."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.core.models import Certificate, Domain, DomainCert, MatchReason, Sighting, utcnow
from app.matching.matcher import Matcher, MatchResult, Reason, Rules

SIGHTING_DEDUP = timedelta(hours=1)


@dataclass
class IngestResult:
    domain: Domain | None
    is_new: bool
    match: MatchResult
    message: str


def ingest(session: Session, matcher: Matcher, fqdn: str, source: str, *,
           raw: dict[str, Any] | None = None, extra_reasons: list[Reason] | None = None,
           force: bool = False, seen_at: datetime | None = None) -> IngestResult:
    """force=True: manuel eklemede skor eşiği aranmaz (resmi/beyaz liste yine reddedilir)."""
    res = matcher.match(fqdn, extra_reasons or [])
    if res.excluded:
        return IngestResult(None, False, res, f"Hariç tutuldu: {res.excluded}")
    if not res.is_candidate and not force:
        return IngestResult(None, False, res, "Eşik altında")

    nd = res.domain
    now = seen_at or utcnow()
    domain = session.scalar(select(Domain).where(Domain.fqdn == nd.fqdn))
    is_new = domain is None
    if is_new:
        domain = Domain(
            fqdn=nd.fqdn, unicode_fqdn=nd.unicode_fqdn, registered_domain=nd.registered_domain,
            suffix=nd.suffix, normalized=nd.searchable, is_idn=nd.is_idn, first_seen=now, last_seen=now,
            score=res.score, level=res.level, rules_version=matcher.rules.version,
        )
        session.add(domain)
        session.flush()
    else:
        domain.last_seen = max(domain.last_seen, now)

    _store_reasons(session, domain, res, matcher.rules, is_new)

    last = session.scalar(
        select(Sighting.seen_at).where(Sighting.domain_id == domain.id, Sighting.source == source)
        .order_by(Sighting.seen_at.desc()).limit(1)
    )
    if last is None or now - last > SIGHTING_DEDUP or source == "manual":
        session.add(Sighting(domain_id=domain.id, source=source, seen_at=now, raw=raw))

    if raw and raw.get("cert"):
        store_certificate(session, domain.id, raw["cert"], source)

    return IngestResult(domain, is_new, res, "Yeni aday" if is_new else "Güncellendi")


# Kaynak kaynaklı gerekçeler (üreteç/manuel) sonraki görülmelerde de korunur
STICKY_RULES = {"typosquat", "combosquat", "manual"}


def _key(rule: str, detail: dict[str, Any]) -> tuple[str, str]:
    return rule, str(sorted(detail.items()))


def _store_reasons(session: Session, domain: Domain, res: MatchResult, rules: Rules, is_new: bool) -> None:
    existing = session.scalars(select(MatchReason).where(MatchReason.domain_id == domain.id)).all()
    merged: dict[tuple[str, str], tuple[str, int, dict[str, Any], str]] = {
        _key(r.rule, r.detail): (r.rule, r.weight, r.detail, r.text()) for r in res.reasons
    }
    for r in existing:
        if r.rule in STICKY_RULES:
            merged.setdefault(_key(r.rule, r.detail), (r.rule, r.weight, r.detail, r.text))
    old = {_key(r.rule, r.detail) for r in existing}
    if not is_new and old == set(merged) and domain.rules_version == rules.version:
        return
    session.execute(delete(MatchReason).where(MatchReason.domain_id == domain.id))
    for rule, weight, detail, text in merged.values():
        session.add(MatchReason(domain_id=domain.id, rule=rule, weight=weight, detail=detail, text=text))
    domain.score = min(100, sum(v[1] for v in merged.values()))
    domain.level = rules.level_for(domain.score)
    domain.rules_version = rules.version


def _ts(value: Any) -> datetime | None:
    if value in (None, ""):
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    if isinstance(value, int | float):
        return datetime.fromtimestamp(value, UTC)
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=UTC)
    except ValueError:
        return None


def store_certificate(session: Session, domain_id: int, cert: dict[str, Any], source: str) -> None:
    sha = (cert.get("sha256") or "").replace(":", "").lower()
    if len(sha) != 64:
        return
    session.execute(
        pg_insert(Certificate).values(
            sha256=sha,
            issuer_cn=(cert.get("issuer_cn") or "")[:255] or None,
            issuer_org=(cert.get("issuer_org") or "")[:255] or None,
            subject_cn=(cert.get("subject_cn") or "")[:255] or None,
            not_before=_ts(cert.get("not_before")),
            not_after=_ts(cert.get("not_after")),
            san=[s[:253] for s in (cert.get("san") or [])][:500],
            source=source,
            ct_log=(cert.get("ct_log") or "")[:255] or None,
        ).on_conflict_do_nothing(index_elements=["sha256"])
    )
    session.execute(
        pg_insert(DomainCert).values(domain_id=domain_id, cert_sha256=sha).on_conflict_do_nothing()
    )
