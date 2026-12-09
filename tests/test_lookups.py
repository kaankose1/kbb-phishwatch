import datetime as dt

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from app.enrich import lookups


def test_parse_cymru_origin_and_asname():
    info = lookups.parse_cymru_origin('"13335 | 104.16.0.0/13 | US | arin | 2014-03-28"')
    assert info == {"asn": 13335, "prefix": "104.16.0.0/13", "country": "US", "registry": "arin"}
    assert lookups.parse_cymru_asname('"13335 | US | arin | 2010-07-14 | CLOUDFLARENET, US"') == "CLOUDFLARENET, US"
    assert lookups.parse_cymru_origin("bozuk") == {}


def test_parse_cymru_multi_origin():
    # Birden fazla ASN dönerse ilki alınır
    assert lookups.parse_cymru_origin('"15169 36040 | 8.8.8.0/24 | US | arin | 2023-12-28"')["asn"] == 15169


RDAP = {
    "objectClassName": "domain",
    "ldhName": "KAYSERI-DESTEK.COM",
    "events": [
        {"eventAction": "registration", "eventDate": "2026-12-07T10:11:12Z"},
        {"eventAction": "expiration", "eventDate": "2027-12-07T10:11:12Z"},
    ],
    "entities": [
        {"roles": ["registrar"], "publicIds": [{"type": "IANA Registrar ID", "identifier": "1068"}],
         "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "NameCheap, Inc."]]],
         "entities": [
             {"roles": ["abuse"], "vcardArray": ["vcard", [
                 ["version", {}, "text", "4.0"], ["fn", {}, "text", "Abuse"],
                 ["tel", {"type": "voice"}, "uri", "tel:+1.6613102107"],
                 ["email", {}, "text", "abuse@namecheap.com"]]]}]},
    ],
}


def test_parse_rdap():
    info = lookups.parse_rdap(RDAP)
    assert info.registrar == "NameCheap, Inc."
    assert info.abuse_email == "abuse@namecheap.com"
    assert info.abuse_phone == "+1.6613102107"
    assert info.registered_at == dt.datetime(2026, 12, 7, 10, 11, 12, tzinfo=dt.UTC)
    assert info.expires_at.year == 2027


def test_parse_rdap_empty():
    info = lookups.parse_rdap({})
    assert info.registrar is None and info.registered_at is None


WHOIS_GTLD = """Domain Name: KAYSERI-YARDIM.SITE
Registry Domain ID: D1234-CNIC
Registrar WHOIS Server: whois.example-registrar.com
Creation Date: 2026-12-08T07:00:00.0Z
Registry Expiry Date: 2027-12-08T23:59:59.0Z
Registrar: Example Registrar LLC
Registrar Abuse Contact Email: abuse@example-registrar.com
Registrar Abuse Contact Phone: +90.2120000000
"""

WHOIS_TR = """** Domain Name: kayseri-destek.com.tr
** Registrar:
NIC Handle		: ornek-metu
Organization Name	: Ornek Bilisim A.S.
** Additional Info:
Created on..............: 2026-Dec-07.
Expires on..............: 2027-Dec-06.
"""


def test_parse_whois_gtld():
    info = lookups.parse_whois(WHOIS_GTLD)
    assert info.registrar == "Example Registrar LLC"
    assert info.abuse_email == "abuse@example-registrar.com"
    assert info.registered_at.date() == dt.date(2026, 12, 8)


def test_parse_whois_trabis():
    info = lookups.parse_whois(WHOIS_TR)
    assert info.registrar == "Ornek Bilisim A.S."
    assert info.registered_at.date() == dt.date(2026, 12, 7)
    assert info.expires_at.date() == dt.date(2027, 12, 6)


def test_dns_digest_order_independent():
    a = lookups.DnsResult(a=["1.1.1.1", "2.2.2.2"], ns=["b", "a"])
    b = lookups.DnsResult(a=["2.2.2.2", "1.1.1.1"], ns=["a", "b"])
    assert a.digest() == b.digest()
    assert a.digest() != lookups.DnsResult(a=["1.1.1.1"]).digest()


def test_is_public_ip_blocks_internal():
    for ip in ["10.1.2.3", "192.168.1.1", "172.16.5.4", "127.0.0.1", "169.254.1.1", "::1", "fd00::1", "bozuk"]:
        assert not lookups.is_public_ip(ip)
    assert lookups.is_public_ip("8.8.8.8")
    assert lookups.fetch_tls_certificate("x.com", "10.0.0.1") is None  # iç IP'ye bağlanmaz


def test_parse_certificate():
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "kayseri-destek.com")])
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "R11"),
                        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Let's Encrypt")])
    now = dt.datetime.now(dt.UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(issuer).public_key(key.public_key())
            .serial_number(1).not_valid_before(now).not_valid_after(now + dt.timedelta(days=90))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("kayseri-destek.com"),
                                                        x509.DNSName("www.kayseri-destek.com")]), False)
            .sign(key, hashes.SHA256()))
    info = lookups.parse_certificate(cert.public_bytes(serialization.Encoding.DER))
    assert info["subject_cn"] == "kayseri-destek.com"
    assert info["issuer_org"] == "Let's Encrypt"
    assert info["san"] == ["kayseri-destek.com", "www.kayseri-destek.com"]
    assert len(info["sha256"]) == 64
