"""Bir adayın pasif zenginleştirmesi ve pivot (ilişki) kayıtları."""

from __future__ import annotations

import logging
from datetime import timedelta

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.core.config import collectors_config
from app.core.db import session_scope
from app.core.models import (
    DnsSnapshot,
    Domain,
    DomainCert,
    DomainPivot,
    IpInfo,
    Pivot,
    Registration,
    utcnow,
)
from app.enrich import lookups
from app.ingest import store_certificate

log = logging.getLogger(__name__)


def add_pivot(session: Session, domain_id: int, kind: str, value: str | None) -> None:
    if not value:
        return
    value = value.strip().lower()[:512]
    pivot_id = session.scalar(
        pg_insert(Pivot).values(kind=kind, value=value)
        .on_conflict_do_update(constraint="uq_pivot_kind_value", set_={"value": value})
        .returning(Pivot.id)
    )
    now = utcnow()
    session.execute(
        pg_insert(DomainPivot).values(domain_id=domain_id, pivot_id=pivot_id, first_seen=now, last_seen=now)
        .on_conflict_do_update(index_elements=["domain_id", "pivot_id"], set_={"last_seen": now})
    )


def _store_dns(session: Session, domain: Domain, res: lookups.DnsResult) -> None:
    digest = res.digest()
    last = session.scalar(select(DnsSnapshot).where(DnsSnapshot.domain_id == domain.id)
                          .order_by(DnsSnapshot.last_seen.desc()).limit(1))
    now = utcnow()
    if last and last.hash == digest:
        last.last_seen = now
    else:
        session.add(DnsSnapshot(domain_id=domain.id, first_seen=now, last_seen=now, rcode=res.rcode,
                                a=res.a, aaaa=res.aaaa, mx=res.mx, ns=res.ns, cname=res.cname, hash=digest))
    domain.is_resolving = bool(res.a or res.aaaa)


def _store_ip(session: Session, ip: str, data: dict) -> None:
    info = session.get(IpInfo, ip)
    if info is None:
        info = IpInfo(ip=ip)
        session.add(info)
    info.asn = data.get("asn")
    info.as_name = (data.get("as_name") or "")[:255] or None
    info.country = data.get("country")
    info.prefix = data.get("prefix")
    info.rir = data.get("registry")
    info.updated_at = utcnow()


def _fresh_registration(session: Session, registered_domain: str, cache_days: int) -> Registration | None:
    last = session.scalar(select(Registration).where(Registration.registered_domain == registered_domain)
                          .order_by(Registration.fetched_at.desc()).limit(1))
    if last and last.fetched_at > utcnow() - timedelta(days=cache_days):
        return last
    return None


def enrich(domain_id: int) -> None:
    """Ağ sorguları DB işlemi (transaction) dışında yapılır, sonuçlar tek seferde yazılır."""
    cfg = collectors_config().get("enrichment", {})
    ip_days = int(cfg.get("ip_info_cache_days", 7))
    reg_days = int(cfg.get("registration_cache_days", 7))
    with session_scope() as s:
        domain = s.get(Domain, domain_id)
        if domain is None:
            return
        fqdn, registered = domain.fqdn, domain.registered_domain
        need_reg = _fresh_registration(s, registered, reg_days) is None

    dns_res = lookups.resolve_domain(fqdn, registered)
    ips = dns_res.a + dns_res.aaaa
    with session_scope() as s:
        cutoff = utcnow() - timedelta(days=ip_days)
        fresh: set[str] = set()
        if ips:
            fresh = set(s.scalars(select(IpInfo.ip).where(IpInfo.ip.in_(ips), IpInfo.updated_at > cutoff)))
    ip_data = {ip: lookups.ip_to_asn(ip) for ip in ips if ip not in fresh}

    reg_info = None
    if need_reg:
        try:
            reg_info = lookups.lookup_registration(registered)
        except Exception as exc:
            log.exception("Kayıt bilgisi alınamadı: %s", registered)
            reg_info = lookups.RegistrationInfo(source="hata", error=str(exc))

    cert = None
    if cfg.get("tls_handshake", True) and dns_res.a:
        cert = lookups.fetch_tls_certificate(fqdn, dns_res.a[0])

    with session_scope() as s:
        domain = s.get(Domain, domain_id)
        if domain is None:
            return
        _store_dns(s, domain, dns_res)
        for ip, data in ip_data.items():
            _store_ip(s, ip, data)
        for ip in ips:
            add_pivot(s, domain_id, "ip", ip)
        for ns in dns_res.ns:
            add_pivot(s, domain_id, "ns", ns)
        for mx in dns_res.mx:
            add_pivot(s, domain_id, "mx", mx)
        if reg_info is not None:
            s.add(Registration(
                registered_domain=registered, source=reg_info.source, registered_at=reg_info.registered_at,
                expires_at=reg_info.expires_at, registrar=reg_info.registrar, abuse_email=reg_info.abuse_email,
                abuse_phone=reg_info.abuse_phone, raw=reg_info.raw, error=reg_info.error, fetched_at=utcnow(),
            ))
            registrar = reg_info.registrar
        else:
            reg = _fresh_registration(s, registered, reg_days)
            registrar = reg.registrar if reg else None
        add_pivot(s, domain_id, "registrar", registrar)
        if cert:
            store_certificate(s, domain_id, cert, "tls")
        s.flush()
        for sha in s.scalars(select(DomainCert.cert_sha256).where(DomainCert.domain_id == domain_id)).all():
            add_pivot(s, domain_id, "cert", sha)
        domain.last_enriched_at = utcnow()


def related_domains(session: Session, domain_id: int, common_threshold: int | None = None,
                    per_pivot: int = 25) -> list[dict]:
    """Aynı IP/NS/MX/sertifika/kayıt firmasını paylaşan diğer adaylar."""
    if common_threshold is None:
        common_threshold = int(collectors_config().get("enrichment", {}).get("pivot_common_threshold", 200))
    pivots = session.execute(
        select(Pivot.id, Pivot.kind, Pivot.value)
        .join(DomainPivot, DomainPivot.pivot_id == Pivot.id)
        .where(DomainPivot.domain_id == domain_id)
    ).all()
    out = []
    for pid, kind, value in pivots:
        count = session.scalar(select(func.count()).select_from(DomainPivot).where(DomainPivot.pivot_id == pid))
        entry = {"kind": kind, "value": value, "count": count - 1, "common": count > common_threshold,
                 "domains": []}
        if not entry["common"] and count > 1:
            entry["domains"] = session.execute(
                select(Domain.id, Domain.fqdn, Domain.score, Domain.status)
                .join(DomainPivot, DomainPivot.domain_id == Domain.id)
                .where(DomainPivot.pivot_id == pid, Domain.id != domain_id)
                .order_by(Domain.score.desc()).limit(per_pivot)
            ).all()
        out.append(entry)
    order = {"ip": 0, "cert": 1, "ns": 2, "mx": 3, "registrar": 4}
    out.sort(key=lambda e: (e["common"], order.get(e["kind"], 9), -e["count"]))
    return out

