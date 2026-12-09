from __future__ import annotations

import logging
from datetime import timedelta
from typing import Any

from sqlalchemy import or_, select

from app.core.config import collectors_config
from app.core.db import session_scope
from app.core.models import Domain, DomainStatus, utcnow
from app.tasks.celery_app import celery_app

log = logging.getLogger(__name__)


@celery_app.task(name="app.tasks.jobs.ingest_candidate")
def ingest_candidate(fqdn: str, source: str, raw: dict[str, Any] | None = None) -> int | None:
    from app.ingest import ingest
    from app.matching.loader import get_matcher

    with session_scope() as s:
        res = ingest(s, get_matcher(), fqdn, source, raw=raw)
        domain_id = res.domain.id if res.domain else None
        is_new = res.is_new
    if domain_id and is_new:
        enrich_domain.delay(domain_id)
    return domain_id


@celery_app.task(name="app.tasks.jobs.enrich_domain", rate_limit="20/s")
def enrich_domain(domain_id: int) -> None:
    from app.enrich.service import enrich

    enrich(domain_id)


@celery_app.task(name="app.tasks.jobs.run_collector")
def run_collector(name: str) -> dict[str, Any]:
    from app.collectors.sources import COLLECTORS

    cls = COLLECTORS.get(name)
    if not cls:
        raise ValueError(f"Bilinmeyen collector: {name}")
    return cls().execute()


@celery_app.task(name="app.tasks.jobs.reenrich_due")
def reenrich_due() -> int:
    cfg = collectors_config().get("reenrich", {})
    cutoff = utcnow() - timedelta(hours=int(cfg.get("max_age_hours", 24)))
    with session_scope() as s:
        ids = list(s.scalars(
            select(Domain.id)
            .where(Domain.status.notin_([DomainStatus.YANLIS_POZITIF.value]))
            .where(or_(Domain.last_enriched_at.is_(None), Domain.last_enriched_at < cutoff))
            .order_by(Domain.last_enriched_at.asc().nullsfirst())
            .limit(int(cfg.get("batch_size", 300)))
        ))
    for i in ids:
        enrich_domain.delay(i)
    return len(ids)
