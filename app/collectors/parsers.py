"""Kaynak verisini ortak biçime çeviren saf fonksiyonlar (ağ erişimi yok, test edilebilir)."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any


def parse_certstream_message(msg: dict[str, Any]) -> tuple[list[str], dict[str, Any]] | None:
    """certstream(-server-go) 'certificate_update' mesajı -> (alan adları, sertifika özeti)."""
    if msg.get("message_type") != "certificate_update":
        return None
    data = msg.get("data") or {}
    leaf = data.get("leaf_cert") or {}
    domains = [d for d in (leaf.get("all_domains") or []) if isinstance(d, str)]
    if not domains:
        return None
    issuer = leaf.get("issuer") or {}
    subject = leaf.get("subject") or {}
    cert = {
        "sha256": leaf.get("sha256") or "",
        "issuer_cn": issuer.get("CN"),
        "issuer_org": issuer.get("O"),
        "subject_cn": subject.get("CN"),
        "not_before": leaf.get("not_before"),
        "not_after": leaf.get("not_after"),
        "san": domains,
        "ct_log": (data.get("source") or {}).get("name"),
        "update_type": data.get("update_type"),
    }
    return domains, cert


def _parse_crtsh_time(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value)
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def parse_crtsh(entries: list[dict[str, Any]], lookback_days: int,
                now: datetime | None = None) -> Iterator[tuple[str, dict[str, Any]]]:
    """crt.sh JSON çıktısı -> (alan adı, sertifika özeti); yalnız son N gün."""
    now = now or datetime.now(UTC)
    limit = now - timedelta(days=lookback_days)
    for e in entries:
        nb = _parse_crtsh_time(e.get("not_before"))
        logged = _parse_crtsh_time(e.get("entry_timestamp"))
        ref = logged or nb
        if ref and ref < limit:
            continue
        names = {n.strip() for n in (e.get("name_value") or "").split("\n") if n.strip()}
        if e.get("common_name"):
            names.add(e["common_name"].strip())
        cert = {
            "crtsh_id": e.get("id"),
            "issuer_name": e.get("issuer_name"),
            "not_before": e.get("not_before"),
            "not_after": e.get("not_after"),
            "serial_number": e.get("serial_number"),
            "san": sorted(names),
        }
        for n in sorted(names):
            if "@" not in n:
                yield n, cert


def parse_domain_lines(text: str) -> Iterator[str]:
    """NRD listesi: her satırda bir alan adı; #'li satırlar ve CSV'nin ilk sütunu desteklenir."""
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        token = line.split(",")[0].split()[0].strip().strip('"')
        if "." in token:
            yield token
