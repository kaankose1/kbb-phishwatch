"""Veri modeli. Şema değişikliği: migrations/versions altına yeni Alembic sürümü ekleyin."""

from __future__ import annotations

import enum
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utcnow() -> datetime:
    return datetime.now(UTC)


class Base(DeclarativeBase):
    pass


class DomainStatus(enum.StrEnum):
    YENI = "yeni"
    INCELENIYOR = "inceleniyor"
    DOGRULANDI = "dogrulandi"
    YANLIS_POZITIF = "yanlis_pozitif"
    BILDIRILDI = "bildirildi"
    KAPANDI = "kapandi"


STATUS_LABELS = {
    DomainStatus.YENI: "Yeni",
    DomainStatus.INCELENIYOR: "İnceleniyor",
    DomainStatus.DOGRULANDI: "Doğrulandı (Sahte)",
    DomainStatus.YANLIS_POZITIF: "Yanlış Pozitif",
    DomainStatus.BILDIRILDI: "Bildirildi",
    DomainStatus.KAPANDI: "Kapandı",
}

STATUS_TRANSITIONS: dict[DomainStatus, list[DomainStatus]] = {
    DomainStatus.YENI: [DomainStatus.INCELENIYOR, DomainStatus.DOGRULANDI, DomainStatus.YANLIS_POZITIF],
    DomainStatus.INCELENIYOR: [DomainStatus.DOGRULANDI, DomainStatus.YANLIS_POZITIF, DomainStatus.YENI],
    DomainStatus.DOGRULANDI: [DomainStatus.BILDIRILDI, DomainStatus.INCELENIYOR],
    DomainStatus.YANLIS_POZITIF: [DomainStatus.INCELENIYOR],
    DomainStatus.BILDIRILDI: [DomainStatus.KAPANDI, DomainStatus.DOGRULANDI],
    DomainStatus.KAPANDI: [DomainStatus.INCELENIYOR],
}


class Source(enum.StrEnum):
    CT_STREAM = "ct_stream"
    CRTSH = "crtsh"
    TYPOSQUAT = "typosquat"
    COMBOSQUAT = "combosquat"
    NRD = "nrd"
    MANUAL = "manual"


SOURCE_LABELS = {
    Source.CT_STREAM: "CT (canlı)",
    Source.CRTSH: "crt.sh",
    Source.TYPOSQUAT: "Typosquat",
    Source.COMBOSQUAT: "Combosquat",
    Source.NRD: "NRD listesi",
    Source.MANUAL: "Manuel / ihbar",
}

TZ = DateTime(timezone=True)


class Domain(Base):
    __tablename__ = "domains"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    fqdn: Mapped[str] = mapped_column(String(253), unique=True)
    unicode_fqdn: Mapped[str] = mapped_column(String(253))
    registered_domain: Mapped[str] = mapped_column(String(253), index=True)
    suffix: Mapped[str] = mapped_column(String(64))
    normalized: Mapped[str] = mapped_column(String(253))
    status: Mapped[str] = mapped_column(String(20), default=DomainStatus.YENI.value, index=True)
    score: Mapped[int] = mapped_column(Integer, default=0, index=True)
    level: Mapped[str] = mapped_column(String(16), default="Düşük")
    rules_version: Mapped[int] = mapped_column(Integer, default=1)
    is_idn: Mapped[bool] = mapped_column(Boolean, default=False)
    is_resolving: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    first_seen: Mapped[datetime] = mapped_column(TZ, default=utcnow, index=True)
    last_seen: Mapped[datetime] = mapped_column(TZ, default=utcnow, index=True)
    last_enriched_at: Mapped[datetime | None] = mapped_column(TZ, nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)

    reasons: Mapped[list[MatchReason]] = relationship(back_populates="domain", cascade="all, delete-orphan",
                                                      order_by="MatchReason.weight.desc()")
    sightings: Mapped[list[Sighting]] = relationship(back_populates="domain", cascade="all, delete-orphan",
                                                     order_by="Sighting.seen_at.desc()")

    __table_args__ = (
        Index("ix_domains_fqdn_trgm", "fqdn", postgresql_using="gin", postgresql_ops={"fqdn": "gin_trgm_ops"}),
        Index("ix_domains_normalized_trgm", "normalized", postgresql_using="gin",
              postgresql_ops={"normalized": "gin_trgm_ops"}),
    )


class Sighting(Base):
    __tablename__ = "sightings"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    domain_id: Mapped[int] = mapped_column(ForeignKey("domains.id", ondelete="CASCADE"), index=True)
    source: Mapped[str] = mapped_column(String(20), index=True)
    seen_at: Mapped[datetime] = mapped_column(TZ, default=utcnow)
    raw: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)

    domain: Mapped[Domain] = relationship(back_populates="sightings")


class MatchReason(Base):
    __tablename__ = "match_reasons"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    domain_id: Mapped[int] = mapped_column(ForeignKey("domains.id", ondelete="CASCADE"), index=True)
    rule: Mapped[str] = mapped_column(String(40))
    weight: Mapped[int] = mapped_column(Integer)
    detail: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)
    text: Mapped[str] = mapped_column(Text)

    domain: Mapped[Domain] = relationship(back_populates="reasons")


class DnsSnapshot(Base):
    __tablename__ = "dns_snapshots"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    domain_id: Mapped[int] = mapped_column(ForeignKey("domains.id", ondelete="CASCADE"), index=True)
    first_seen: Mapped[datetime] = mapped_column(TZ, default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(TZ, default=utcnow)
    rcode: Mapped[str] = mapped_column(String(16))
    a: Mapped[list[str]] = mapped_column(ARRAY(String), default=list)
    aaaa: Mapped[list[str]] = mapped_column(ARRAY(String), default=list)
    mx: Mapped[list[str]] = mapped_column(ARRAY(String), default=list)
    ns: Mapped[list[str]] = mapped_column(ARRAY(String), default=list)
    cname: Mapped[list[str]] = mapped_column(ARRAY(String), default=list)
    hash: Mapped[str] = mapped_column(String(64))


class IpInfo(Base):
    __tablename__ = "ip_info"

    ip: Mapped[str] = mapped_column(String(45), primary_key=True)
    asn: Mapped[int | None] = mapped_column(Integer, nullable=True)
    as_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    country: Mapped[str | None] = mapped_column(String(8), nullable=True)
    prefix: Mapped[str | None] = mapped_column(String(64), nullable=True)
    rir: Mapped[str | None] = mapped_column(String(16), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(TZ, default=utcnow)


class Registration(Base):
    __tablename__ = "registrations"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    registered_domain: Mapped[str] = mapped_column(String(253), index=True)
    source: Mapped[str] = mapped_column(String(10))  # rdap / whois / hata
    registered_at: Mapped[datetime | None] = mapped_column(TZ, nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(TZ, nullable=True)
    registrar: Mapped[str | None] = mapped_column(String(255), nullable=True)
    abuse_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    abuse_phone: Mapped[str | None] = mapped_column(String(64), nullable=True)
    raw: Mapped[str | None] = mapped_column(Text, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    fetched_at: Mapped[datetime] = mapped_column(TZ, default=utcnow)


class Certificate(Base):
    __tablename__ = "certificates"

    sha256: Mapped[str] = mapped_column(String(64), primary_key=True)
    issuer_cn: Mapped[str | None] = mapped_column(String(255), nullable=True)
    issuer_org: Mapped[str | None] = mapped_column(String(255), nullable=True)
    subject_cn: Mapped[str | None] = mapped_column(String(255), nullable=True)
    not_before: Mapped[datetime | None] = mapped_column(TZ, nullable=True)
    not_after: Mapped[datetime | None] = mapped_column(TZ, nullable=True)
    san: Mapped[list[str]] = mapped_column(ARRAY(String), default=list)
    source: Mapped[str] = mapped_column(String(20))  # ct_stream / crtsh / tls
    ct_log: Mapped[str | None] = mapped_column(String(255), nullable=True)
    first_seen: Mapped[datetime] = mapped_column(TZ, default=utcnow)


class DomainCert(Base):
    __tablename__ = "domain_certs"

    domain_id: Mapped[int] = mapped_column(ForeignKey("domains.id", ondelete="CASCADE"), primary_key=True)
    cert_sha256: Mapped[str] = mapped_column(ForeignKey("certificates.sha256", ondelete="CASCADE"),
                                             primary_key=True)


class Pivot(Base):
    __tablename__ = "pivots"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    kind: Mapped[str] = mapped_column(String(20))  # ip, ns, cert, registrar (Faz 2-3: iban, phone, favicon)
    value: Mapped[str] = mapped_column(String(512))

    __table_args__ = (UniqueConstraint("kind", "value", name="uq_pivot_kind_value"),)


class DomainPivot(Base):
    __tablename__ = "domain_pivots"

    domain_id: Mapped[int] = mapped_column(ForeignKey("domains.id", ondelete="CASCADE"), primary_key=True)
    pivot_id: Mapped[int] = mapped_column(ForeignKey("pivots.id", ondelete="CASCADE"), primary_key=True,
                                          index=True)
    first_seen: Mapped[datetime] = mapped_column(TZ, default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(TZ, default=utcnow)


class Permutation(Base):
    __tablename__ = "permutations"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    candidate: Mapped[str] = mapped_column(String(253), unique=True)
    kind: Mapped[str] = mapped_column(String(12))  # typosquat / combosquat
    base: Mapped[str] = mapped_column(String(253))
    algo: Mapped[str] = mapped_column(String(40))
    last_checked: Mapped[datetime | None] = mapped_column(TZ, nullable=True)
    registered: Mapped[bool | None] = mapped_column(Boolean, nullable=True)


class AllowlistEntry(Base):
    __tablename__ = "allowlist"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    domain: Mapped[str] = mapped_column(String(253), unique=True)
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(TZ, default=utcnow)


class CollectorRun(Base):
    __tablename__ = "collector_runs"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    collector: Mapped[str] = mapped_column(String(32), index=True)
    started_at: Mapped[datetime] = mapped_column(TZ, default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(TZ, nullable=True)
    ok: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    stats: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)


class AuditLog(Base):
    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    at: Mapped[datetime] = mapped_column(TZ, default=utcnow, index=True)
    actor: Mapped[str] = mapped_column(String(64))
    action: Mapped[str] = mapped_column(String(64))
    target: Mapped[str | None] = mapped_column(String(253), nullable=True)
    detail: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)
    ip: Mapped[str | None] = mapped_column(String(45), nullable=True)
