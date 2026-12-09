"""Panel testleri: giriş (parola + TOTP), CSRF, hız sınırı, liste/detay, manuel ekleme, durum ve beyaz liste."""

from __future__ import annotations

import re

import pyotp
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.core.models import AllowlistEntry, AuditLog, Domain

pytestmark = pytest.mark.db


@pytest.fixture
def client(db, no_celery, monkeypatch):
    from app.matching import loader
    from app.web import auth
    from app.web.main import app

    monkeypatch.setattr(auth, "_limiter", auth._RateLimiter())
    loader.invalidate()
    with TestClient(app) as c:
        yield c


def csrf_of(html: str) -> str:
    return re.search(r'name="csrf" value="([^"]+)"', html).group(1)


def login(c: TestClient, password="test-parola-123", code=None):
    page = c.get("/login")
    code = code if code is not None else pyotp.TOTP("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP").now()
    return c.post("/login", data={"username": "admin", "password": password, "totp": code,
                                  "csrf": csrf_of(page.text)}, follow_redirects=False)


def test_requires_login(client):
    r = client.get("/", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login"


def test_security_headers(client):
    r = client.get("/login")
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert r.headers["x-content-type-options"] == "nosniff"


def test_login_wrong_totp_and_password(client, db):
    assert "hatalı" in login(client, code="000000").text
    assert "hatalı" in login(client, password="yanlis").text
    db.expire_all()
    assert db.scalar(select(AuditLog).where(AuditLog.action == "giris_basarisiz")) is not None


def test_login_csrf_required(client):
    client.get("/login")
    r = client.post("/login", data={"username": "admin", "password": "x", "totp": "1", "csrf": "sahte"})
    assert r.status_code == 403


def test_login_rate_limit(client):
    for _ in range(5):
        login(client, password="yanlis")
    r = login(client)  # doğru bilgilerle bile engelli
    assert "Çok fazla" in r.text


def test_full_flow(client, db):
    r = login(client)
    assert r.status_code == 303 and r.headers["location"] == "/"
    page = client.get("/ekle")
    assert page.status_code == 200
    r = client.post("/ekle", data={"alan_adlari": "kayseri-destek-basvuru.online\nhttps://portal.kayseri.bel.tr/x\nbozuk",
                                   "not": "ALO 153 ihbarı", "csrf": csrf_of(page.text)})
    assert "Yeni aday" in r.text and "resmi alan adı" in r.text and "Geçersiz" in r.text

    lst = client.get("/?min_skor=50&q=destek")
    assert "kayseri-destek-basvuru.online" in lst.text
    assert "kayseri-destek-basvuru.online" not in client.get("/?min_skor=99").text
    assert "kayseri-destek-basvuru.online" in client.get("/?kaynak=manual").text

    db.expire_all()
    d = db.scalar(select(Domain).where(Domain.fqdn == "kayseri-destek-basvuru.online"))
    det = client.get(f"/domains/{d.id}")
    assert "Neden yakalandı" in det.text and "Korunan kelime" in det.text and "ALO 153" in det.text

    r = client.post(f"/domains/{d.id}/durum", data={"durum": "kapandi", "csrf": csrf_of(det.text)})
    assert "izin verilmiyor" in r.text  # yeni -> kapandı geçişi yok

    r = client.post(f"/domains/{d.id}/durum", data={"durum": "yanlis_pozitif", "not": "belediye iştiraki",
                                                    "beyaz_liste": "1", "csrf": csrf_of(det.text)},
                    follow_redirects=False)
    assert r.status_code == 303
    db.expire_all()
    d = db.get(Domain, d.id)
    assert d.status == "yanlis_pozitif" and "belediye iştiraki" in d.notes
    assert db.scalar(select(AllowlistEntry).where(AllowlistEntry.domain == "kayseri-destek-basvuru.online"))

    # Beyaz listeye eklenen artık manuel olarak da eklenemez
    page = client.get("/ekle")
    r = client.post("/ekle", data={"alan_adlari": "www.kayseri-destek-basvuru.online", "csrf": csrf_of(page.text)})
    assert "beyaz liste" in r.text

    for path in ("/kaynaklar", "/beyaz-liste", "/denetim"):
        assert client.get(path).status_code == 200
    actions = set(db.scalars(select(AuditLog.action)))
    assert {"giris", "manuel_ekleme", "durum_degisti", "beyaz_listeye_eklendi"} <= actions


def test_post_without_csrf_rejected(client, db):
    login(client)
    assert client.post("/ekle", data={"alan_adlari": "kayseri-x.com", "csrf": "yok"}).status_code == 403


def test_logout(client):
    login(client)
    page = client.get("/")
    client.post("/logout", data={"csrf": csrf_of(page.text)})
    assert client.get("/", follow_redirects=False).status_code == 303
