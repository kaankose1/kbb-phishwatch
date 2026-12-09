"""Veritabanı entegrasyon testleri: ingest, sertifika, pivot/ilişki, collector kaydı, zenginleştirme."""

from __future__ import annotations

from datetime import timedelta

import pytest
from sqlalchemy import func, select

from app.core.models import (
    Certificate,
    CollectorRun,
    DnsSnapshot,
    Domain,
    DomainCert,
    IpInfo,
    MatchReason,
    Registration,
    Sighting,
    utcnow,
)
from app.ingest import ingest
from app.matching.loader import build_matcher
from app.matching.matcher import Reason

pytestmark = pytest.mark.db

CERT = {"sha256": "0A:1B:2C:3D:4E:5F:60:71:82:93:A4:B5:C6:D7:E8:F9:0A:1B:2C:3D:4E:5F:60:71:82:93:A4:B5:C6:D7:E8:F9",
        "issuer_org": "Let's Encrypt", "issuer_cn": "R11", "subject_cn": "kayseri-destek.com",
        "not_before": 1765276400, "not_after": 1773052400, "san": ["kayseri-destek.com"], "ct_log": "Argon"}


@pytest.fixture
def m():
    return build_matcher(with_db=False)


def test_ingest_new_candidate(db, m):
    res = ingest(db, m, "kayseri-destek.online", "ct_stream", raw={"cert": CERT})
    db.flush()
    assert res.is_new and res.domain.score == res.match.score
    d = db.scalar(select(Domain).where(Domain.fqdn == "kayseri-destek.online"))
    assert d.status == "yeni" and d.level == res.match.level
    reasons = db.scalars(select(MatchReason.rule).where(MatchReason.domain_id == d.id)).all()
    assert {"strong_keyword", "topic_with_anchor", "suspicious_tld"} <= set(reasons)
    assert db.scalar(select(func.count()).select_from(Sighting)) == 1
    cert = db.get(Certificate, CERT["sha256"].replace(":", "").lower())
    assert cert.issuer_org == "Let's Encrypt" and cert.not_before.year == 2025
    assert db.scalar(select(func.count()).select_from(DomainCert)) == 1


def test_ingest_rejects_official_and_below_threshold(db, m):
    assert ingest(db, m, "portal.kayseri.bel.tr", "ct_stream").domain is None
    assert ingest(db, m, "google.com", "ct_stream").domain is None
    assert ingest(db, m, "portal.kayseri.bel.tr", "manual", force=True).domain is None  # manuel de reddedilir
    assert db.scalar(select(func.count()).select_from(Domain)) == 0


def test_manual_force_below_threshold(db, m):
    res = ingest(db, m, "ornek-sahte-site.com", "manual", force=True,
                 extra_reasons=[Reason("manual", 0, {"note": "ALO 153"})])
    assert res.domain is not None and res.domain.score == 0


def test_sighting_dedup_and_update(db, m):
    first = utcnow() - timedelta(hours=3)
    ingest(db, m, "kayseri-yardim.site", "ct_stream", seen_at=first)
    ingest(db, m, "kayseri-yardim.site", "ct_stream", seen_at=first + timedelta(minutes=10))  # tekrar: kayıt yok
    ingest(db, m, "kayseri-yardim.site", "crtsh", seen_at=first + timedelta(minutes=20))
    res = ingest(db, m, "kayseri-yardim.site", "ct_stream", seen_at=first + timedelta(hours=2))
    db.flush()
    assert not res.is_new
    assert db.scalar(select(func.count()).select_from(Sighting)) == 3
    assert res.domain.last_seen == first + timedelta(hours=2)


def test_sticky_generator_reason_kept(db, m):
    reason = Reason("typosquat", 20, {"base": "kayseri", "algo": "harf-eksiltme"})
    r1 = ingest(db, m, "kayser.online", "typosquat", extra_reasons=[reason])
    db.flush()
    assert r1.domain is not None
    score = r1.domain.score
    # Sonradan CT'de görülünce üreteç gerekçesi kaybolmamalı
    r2 = ingest(db, m, "kayser.online", "ct_stream", force=True)
    db.flush()
    rules = set(db.scalars(select(MatchReason.rule).where(MatchReason.domain_id == r2.domain.id)))
    assert "typosquat" in rules and r2.domain.score == score


def test_collector_run_recorded(db):
    from app.collectors.base import Collector

    class Dummy(Collector):
        name = "dummy"

        def run(self):
            return {"names": 3}

    class Broken(Collector):
        name = "broken"

        def run(self):
            raise RuntimeError("bağlantı hatası")

    assert Dummy({"enabled": True}).execute() == {"names": 3}
    Broken({"enabled": True}).execute()
    assert Dummy({"enabled": False}).execute() == {"skipped": "devre dışı"}
    db.expire_all()
    runs = {r.collector: r for r in db.scalars(select(CollectorRun))}
    assert runs["dummy"].ok and runs["dummy"].stats == {"names": 3}
    assert runs["broken"].ok is False and "bağlantı hatası" in runs["broken"].error


def test_enrich_and_related(db, m, monkeypatch):
    from app.enrich import lookups, service

    for name in ("kayseri-destek.online", "kayseri-yardim.site", "kayseri-haber.com"):
        ingest(db, m, name, "ct_stream")
    db.commit()
    ids = {d.fqdn: d.id for d in db.scalars(select(Domain))}

    dns_map = {
        "kayseri-destek.online": lookups.DnsResult(a=["203.0.113.10"], ns=["ns1.kotu-host.example"]),
        "kayseri-yardim.site": lookups.DnsResult(a=["203.0.113.10"], ns=["ns1.baska.example"]),
        "kayseri-haber.com": lookups.DnsResult(rcode="NXDOMAIN"),
    }
    monkeypatch.setattr(lookups, "resolve_domain", lambda fqdn, reg: dns_map[fqdn])
    monkeypatch.setattr(lookups, "ip_to_asn", lambda ip: {"asn": 64500, "as_name": "ORNEK-HOSTING", "country": "NL",
                                                          "prefix": "203.0.113.0/24", "registry": "ripencc"})
    monkeypatch.setattr(lookups, "lookup_registration",
                        lambda d: lookups.RegistrationInfo(source="rdap", registrar="Ornek Registrar",
                                                           abuse_email="abuse@ornek.example"))
    monkeypatch.setattr(lookups, "fetch_tls_certificate", lambda fqdn, ip: None)

    for i in ids.values():
        service.enrich(i)
    service.enrich(ids["kayseri-destek.online"])  # ikinci kez: DNS değişmedi -> yeni snapshot yok

    db.expire_all()
    snaps = db.scalars(select(DnsSnapshot).where(DnsSnapshot.domain_id == ids["kayseri-destek.online"])).all()
    assert len(snaps) == 1 and snaps[0].a == ["203.0.113.10"]
    assert db.get(IpInfo, "203.0.113.10").as_name == "ORNEK-HOSTING"
    assert db.get(Domain, ids["kayseri-destek.online"]).is_resolving is True
    assert db.get(Domain, ids["kayseri-haber.com"]).is_resolving is False
    assert db.scalar(select(func.count()).select_from(Registration)) == 3

    rel = service.related_domains(db, ids["kayseri-destek.online"])
    ip_rel = next(r for r in rel if r["kind"] == "ip")
    assert [d.fqdn for d in ip_rel["domains"]] == ["kayseri-yardim.site"]
    reg_rel = next(r for r in rel if r["kind"] == "registrar")
    assert reg_rel["count"] == 2

    # DNS değişirse yeni snapshot oluşur
    dns_map["kayseri-destek.online"] = lookups.DnsResult(a=["198.51.100.7"], ns=["ns1.kotu-host.example"])
    service.enrich(ids["kayseri-destek.online"])
    db.expire_all()
    assert db.scalar(select(func.count()).select_from(DnsSnapshot)
                     .where(DnsSnapshot.domain_id == ids["kayseri-destek.online"])) == 2
