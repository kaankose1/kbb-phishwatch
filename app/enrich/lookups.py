"""Pasif zenginleştirme sorguları: DNS, IP->ASN (Team Cymru DNS), RDAP, WHOIS, TLS sertifikası.

Ayrıştırma fonksiyonları (parse_*) ağdan bağımsızdır ve testlerle doğrulanır.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import re
import socket
import ssl
import threading
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import dns.exception
import dns.resolver
import dns.reversename
import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import ExtensionOID, NameOID

from app.core.config import get_settings

log = logging.getLogger(__name__)


# =========================================================================== DNS
@dataclass
class DnsResult:
    rcode: str = "NOERROR"
    a: list[str] = field(default_factory=list)
    aaaa: list[str] = field(default_factory=list)
    mx: list[str] = field(default_factory=list)
    ns: list[str] = field(default_factory=list)
    cname: list[str] = field(default_factory=list)

    def digest(self) -> str:
        payload = json.dumps([self.rcode, sorted(self.a), sorted(self.aaaa), sorted(self.mx), sorted(self.ns),
                              sorted(self.cname)])
        return hashlib.sha256(payload.encode()).hexdigest()


def resolver() -> dns.resolver.Resolver:
    s = get_settings()
    r = dns.resolver.Resolver(configure=False)
    r.nameservers = [s.dns_resolver]
    r.lifetime = s.dns_timeout
    return r


def _query(r: dns.resolver.Resolver, name: str, rtype: str) -> list[str]:
    try:
        ans = r.resolve(name, rtype)
    except (dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout):
        return []
    out = []
    for rr in ans:
        if rtype == "MX":
            out.append(str(rr.exchange).rstrip(".").lower())
        elif rtype in ("NS", "CNAME"):
            out.append(str(rr.target).rstrip(".").lower())
        else:
            out.append(rr.to_text())
    return sorted(set(out))


def resolve_domain(fqdn: str, registered_domain: str) -> DnsResult:
    r = resolver()
    res = DnsResult()
    try:
        res.a = _query(r, fqdn, "A")
    except dns.resolver.NXDOMAIN:
        res.rcode = "NXDOMAIN"
    if res.rcode != "NXDOMAIN":
        for attr, rtype in (("aaaa", "AAAA"), ("mx", "MX"), ("cname", "CNAME")):
            try:
                setattr(res, attr, _query(r, fqdn, rtype))
            except dns.resolver.NXDOMAIN:
                pass
    try:
        res.ns = _query(r, registered_domain, "NS")
    except dns.resolver.NXDOMAIN:
        res.ns = []
    return res


# =========================================================================== IP -> ASN
def parse_cymru_origin(txt: str) -> dict[str, Any]:
    # "13335 | 104.16.0.0/13 | US | arin | 2014-03-28"
    parts = [p.strip() for p in txt.strip('"').split("|")]
    if len(parts) < 3:
        return {}
    asn = parts[0].split()[0] if parts[0] else ""
    return {"asn": int(asn) if asn.isdigit() else None, "prefix": parts[1] or None,
            "country": parts[2] or None, "registry": parts[3] if len(parts) > 3 else None}


def parse_cymru_asname(txt: str) -> str | None:
    # "13335 | US | arin | 2010-07-14 | CLOUDFLARENET, US"
    parts = [p.strip() for p in txt.strip('"').split("|")]
    return parts[4] if len(parts) >= 5 and parts[4] else None


def ip_to_asn(ip: str) -> dict[str, Any]:
    addr = ipaddress.ip_address(ip)
    rev = dns.reversename.from_address(ip).to_text(omit_final_dot=True)
    rev = rev.replace(".in-addr.arpa", "").replace(".ip6.arpa", "")
    zone = "origin.asn.cymru.com" if addr.version == 4 else "origin6.asn.cymru.com"
    r = resolver()
    try:
        info = parse_cymru_origin(r.resolve(f"{rev}.{zone}", "TXT")[0].to_text())
        if info.get("asn"):
            info["as_name"] = parse_cymru_asname(r.resolve(f"AS{info['asn']}.asn.cymru.com", "TXT")[0].to_text())
        return info
    except (dns.exception.DNSException, IndexError) as exc:
        log.debug("ASN sorgusu başarısız %s: %s", ip, exc)
        return {}


# =========================================================================== RDAP / WHOIS
@dataclass
class RegistrationInfo:
    source: str
    registered_at: datetime | None = None
    expires_at: datetime | None = None
    registrar: str | None = None
    abuse_email: str | None = None
    abuse_phone: str | None = None
    raw: str | None = None
    error: str | None = None


def _dt(value: str | None) -> datetime | None:
    if not value:
        return None
    value = value.strip().rstrip(".")
    for fmt in (None, "%Y-%b-%d", "%d-%b-%Y", "%Y.%m.%d", "%d.%m.%Y", "%Y-%m-%d %H:%M:%S", "%Y/%m/%d"):
        try:
            dt = datetime.fromisoformat(value.replace("Z", "+00:00")) if fmt is None else datetime.strptime(value, fmt)
            return dt if dt.tzinfo else dt.replace(tzinfo=UTC)
        except ValueError:
            continue
    return None


def _vcard(entity: dict[str, Any], key: str) -> str | None:
    vcard = entity.get("vcardArray")
    if not isinstance(vcard, list) or len(vcard) < 2:
        return None
    for item in vcard[1]:
        if isinstance(item, list) and len(item) >= 4 and item[0] == key:
            val = item[3]
            if isinstance(val, list):
                val = " ".join(str(v) for v in val if v)
            return str(val).replace("mailto:", "").replace("tel:", "") or None
    return None


def parse_rdap(data: dict[str, Any]) -> RegistrationInfo:
    info = RegistrationInfo(source="rdap")
    for ev in data.get("events", []) or []:
        action = ev.get("eventAction")
        if action == "registration":
            info.registered_at = _dt(ev.get("eventDate"))
        elif action == "expiration":
            info.expires_at = _dt(ev.get("eventDate"))

    def walk(entities: list[dict[str, Any]], parent_is_registrar: bool = False) -> None:
        for ent in entities or []:
            roles = ent.get("roles") or []
            if "registrar" in roles and not info.registrar:
                info.registrar = _vcard(ent, "fn")
            if "abuse" in roles and (parent_is_registrar or not info.abuse_email):
                info.abuse_email = info.abuse_email or _vcard(ent, "email")
                info.abuse_phone = info.abuse_phone or _vcard(ent, "tel")
            walk(ent.get("entities") or [], "registrar" in roles)

    walk(data.get("entities") or [])
    return info


_WHOIS_PATTERNS = {
    "registered_at": [r"Creation Date:[ \t]*(.+)", r"Created On:[ \t]*(.+)", r"Created on\.*:[ \t]*(.+)",
                      r"Registered on:[ \t]*(.+)", r"created:[ \t]*(.+)", r"Registration Time:[ \t]*(.+)"],
    "expires_at": [r"Registry Expiry Date:[ \t]*(.+)", r"Expiration Date:[ \t]*(.+)", r"Expires on\.*:[ \t]*(.+)",
                   r"expires:[ \t]*(.+)", r"paid-till:[ \t]*(.+)"],
    "registrar": [r"\*\* Registrar:[ \t]*\n(?:.*\n){0,3}?[ \t]*Organization Name[ \t]*:[ \t]*(.+)",
                  r"^Registrar:[ \t]*(.+)", r"Sponsoring Registrar:[ \t]*(.+)", r"^registrar:[ \t]*(.+)"],
    "abuse_email": [r"Registrar Abuse Contact Email:[ \t]*(.+)", r"abuse-mailbox:[ \t]*(.+)",
                    r"([\w.+-]*abuse[\w.+-]*@[\w-]+\.[\w.-]+)"],
    "abuse_phone": [r"Registrar Abuse Contact Phone:[ \t]*(.+)"],
}


def parse_whois(text: str) -> RegistrationInfo:
    info = RegistrationInfo(source="whois", raw=text[:20000])
    for attr, patterns in _WHOIS_PATTERNS.items():
        for pat in patterns:
            m = re.search(pat, text, re.IGNORECASE | re.MULTILINE)
            if m and m.group(1).strip():
                value = m.group(1).strip()
                if attr in ("registered_at", "expires_at"):
                    setattr(info, attr, _dt(value))
                else:
                    setattr(info, attr, value[:255])
                break
    return info


_bootstrap: tuple[float, dict[str, str]] | None = None
_bootstrap_lock = threading.Lock()


def rdap_base(tld: str) -> str | None:
    global _bootstrap
    with _bootstrap_lock:
        if _bootstrap is None or time.time() - _bootstrap[0] > 86400:
            mapping: dict[str, str] = {}
            try:
                resp = httpx.get("https://data.iana.org/rdap/dns.json", timeout=20)
                resp.raise_for_status()
                for tlds, urls in resp.json().get("services", []):
                    url = next((u for u in urls if u.startswith("https")), urls[0])
                    for t in tlds:
                        mapping[t.lower()] = url if url.endswith("/") else url + "/"
            except (httpx.HTTPError, ValueError) as exc:
                log.warning("RDAP bootstrap alınamadı: %s", exc)
            _bootstrap = (time.time(), mapping)
        return _bootstrap[1].get(tld.lower())


def whois_query(server: str, query: str, timeout: float = 15) -> str:
    with socket.create_connection((server, 43), timeout=timeout) as sock:
        sock.sendall((query + "\r\n").encode("idna" if not query.isascii() else "ascii"))
        chunks = []
        while True:
            data = sock.recv(4096)
            if not data:
                break
            chunks.append(data)
            if sum(len(c) for c in chunks) > 200_000:
                break
    return b"".join(chunks).decode("utf-8", errors="replace")


def lookup_registration(registered_domain: str) -> RegistrationInfo:
    tld = registered_domain.rsplit(".", 1)[-1]
    base = rdap_base(tld)
    ua = get_settings().http_user_agent
    if base:
        try:
            resp = httpx.get(f"{base}domain/{registered_domain}", timeout=20, follow_redirects=True,
                             headers={"Accept": "application/rdap+json", "User-Agent": ua})
            if resp.status_code == 200:
                info = parse_rdap(resp.json())
                info.raw = resp.text[:20000]
                return info
            if resp.status_code == 404:
                return RegistrationInfo(source="rdap", error="RDAP: kayıt bulunamadı (404)")
        except (httpx.HTTPError, ValueError) as exc:
            log.info("RDAP başarısız %s: %s; WHOIS deneniyor", registered_domain, exc)
    try:
        iana = whois_query("whois.iana.org", tld)
        m = re.search(r"^whois:\s*(\S+)", iana, re.MULTILINE)
        if not m:
            return RegistrationInfo(source="whois", error=f".{tld} için WHOIS sunucusu yok")
        text = whois_query(m.group(1), registered_domain)
        return parse_whois(text)
    except OSError as exc:
        return RegistrationInfo(source="whois", error=f"WHOIS hatası: {exc}")


# =========================================================================== TLS
def parse_certificate(der: bytes) -> dict[str, Any]:
    cert = x509.load_der_x509_certificate(der)

    def name_attr(name: x509.Name, oid) -> str | None:
        attrs = name.get_attributes_for_oid(oid)
        return attrs[0].value if attrs else None

    try:
        san = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
        names = san.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        names = []
    return {
        "sha256": cert.fingerprint(hashes.SHA256()).hex(),
        "issuer_cn": name_attr(cert.issuer, NameOID.COMMON_NAME),
        "issuer_org": name_attr(cert.issuer, NameOID.ORGANIZATION_NAME),
        "subject_cn": name_attr(cert.subject, NameOID.COMMON_NAME),
        "not_before": cert.not_valid_before_utc.isoformat(),
        "not_after": cert.not_valid_after_utc.isoformat(),
        "san": list(names),
    }


def is_public_ip(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def fetch_tls_certificate(fqdn: str, ip: str, timeout: float = 8) -> dict[str, Any] | None:
    """Yalnız TLS el sıkışması (HTTP isteği yok). İç/özel IP'lere asla bağlanmaz."""
    if not is_public_ip(ip):
        return None
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # noqa: S323 - yalnız sertifikayı okumak için
    try:
        with socket.create_connection((ip, 443), timeout=timeout) as sock, \
                ctx.wrap_socket(sock, server_hostname=fqdn) as tls:
            der = tls.getpeercert(binary_form=True)
    except (OSError, ssl.SSLError):
        return None
    return parse_certificate(der) if der else None
