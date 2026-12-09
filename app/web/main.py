"""Analist paneli (Türkçe, sunucu taraflı HTML; harici CDN/JS yok)."""

from __future__ import annotations

import logging
import time
from datetime import timedelta
from pathlib import Path
from typing import Annotated

from fastapi import Depends, FastAPI, Form, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import exists, func, or_, select, text
from sqlalchemy.orm import Session
from starlette.middleware.sessions import SessionMiddleware

from app.core.config import get_settings
from app.core.db import get_db
from app.core.models import (
    SOURCE_LABELS,
    STATUS_LABELS,
    STATUS_TRANSITIONS,
    AllowlistEntry,
    AuditLog,
    Certificate,
    CollectorRun,
    DnsSnapshot,
    Domain,
    DomainCert,
    DomainStatus,
    IpInfo,
    Registration,
    Sighting,
    utcnow,
)
from app.web import auth

log = logging.getLogger(__name__)
HERE = Path(__file__).parent
settings = get_settings()

app = FastAPI(title="KBB Sahte Alan Adı İzleme", docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(
    SessionMiddleware,
    secret_key=settings.secret_key,
    session_cookie="pw_session",
    max_age=settings.session_max_age_hours * 3600,
    same_site="strict",
    https_only=settings.cookie_secure,
)
app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
templates = Jinja2Templates(directory=HERE / "templates")
templates.env.globals.update(STATUS_LABELS={k.value: v for k, v in STATUS_LABELS.items()},
                             SOURCE_LABELS={k.value: v for k, v in SOURCE_LABELS.items()})


def _fmt(dt) -> str:
    if not dt:
        return "—"
    from zoneinfo import ZoneInfo

    return dt.astimezone(ZoneInfo("Europe/Istanbul")).strftime("%d.%m.%Y %H:%M")


templates.env.filters["tarih"] = _fmt

SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
                               "frame-ancestors 'none'; form-action 'self'; base-uri 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    for k, v in SECURITY_HEADERS.items():
        response.headers.setdefault(k, v)
    return response


@app.exception_handler(auth.LoginRequired)
async def _login_required(request: Request, exc: auth.LoginRequired):
    return RedirectResponse("/login", status_code=303)


DB = Annotated[Session, Depends(get_db)]
User = Annotated[str, Depends(auth.current_user)]


def audit(db: Session, request: Request, actor: str, action: str, target: str | None = None, **detail) -> None:
    db.add(AuditLog(actor=actor, action=action, target=target, detail=detail, ip=auth.client_ip(request)))


def render(request: Request, name: str, **ctx) -> HTMLResponse:
    ctx.setdefault("user", request.session.get("user"))
    ctx["csrf"] = auth.csrf_token(request)
    return templates.TemplateResponse(request, name, ctx)


# ------------------------------------------------------------------ sağlık
@app.get("/health")
def health(db: DB) -> JSONResponse:
    db.execute(text("SELECT 1"))
    return JSONResponse({"durum": "ok"})


# ------------------------------------------------------------------ giriş
@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    return render(request, "login.html", totp=auth.totp_enabled(), error=None,
                  configured=bool(settings.admin_password))


@app.post("/login")
def login(request: Request, db: DB, username: str = Form(""), password: str = Form(""),
          totp: str = Form(""), csrf: str = Form("")):
    auth.verify_csrf(request, csrf)
    ip = auth.client_ip(request)
    lim = auth.limiter()
    if lim.blocked(ip):
        audit(db, request, username or "?", "giris_engellendi")
        return render(request, "login.html", totp=auth.totp_enabled(), configured=True,
                      error="Çok fazla hatalı deneme. 15 dakika sonra tekrar deneyin.")
    if not auth.check_credentials(username, password, totp):
        lim.fail(ip)
        audit(db, request, username or "?", "giris_basarisiz")
        return render(request, "login.html", totp=auth.totp_enabled(), configured=bool(settings.admin_password),
                      error="Kullanıcı adı, parola veya doğrulama kodu hatalı.")
    lim.reset(ip)
    request.session.clear()
    request.session.update({"user": username, "login_at": time.time()})
    audit(db, request, username, "giris")
    return RedirectResponse("/", status_code=303)


@app.post("/logout")
def logout(request: Request, db: DB, user: User, csrf: str = Form("")):
    auth.verify_csrf(request, csrf)
    audit(db, request, user, "cikis")
    request.session.clear()
    return RedirectResponse("/login", status_code=303)


# ------------------------------------------------------------------ liste
PAGE_SIZE = 50
SORTS = {"son": Domain.last_seen.desc(), "ilk": Domain.first_seen.desc(), "skor": Domain.score.desc()}


@app.get("/", response_class=HTMLResponse)
def domain_list(request: Request, db: DB, user: User,
                min_skor: int = Query(0, ge=0, le=100), kaynak: str = "", durum: str = "",
                gun: int = Query(0, ge=0, le=3650), q: str = "", sirala: str = "son",
                sayfa: int = Query(1, ge=1)):
    stmt = select(Domain)
    if min_skor:
        stmt = stmt.where(Domain.score >= min_skor)
    if durum:
        stmt = stmt.where(Domain.status == durum)
    if gun:
        stmt = stmt.where(Domain.first_seen >= utcnow() - timedelta(days=gun))
    if kaynak:
        stmt = stmt.where(exists().where(Sighting.domain_id == Domain.id, Sighting.source == kaynak))
    if q.strip():
        term = q.strip().lower()
        stmt = stmt.where(or_(Domain.fqdn.contains(term), Domain.normalized.contains(term),
                              func.similarity(Domain.normalized, term) > 0.3))
    total = db.scalar(select(func.count()).select_from(stmt.subquery()))
    rows = db.scalars(stmt.order_by(SORTS.get(sirala, SORTS["son"]), Domain.id.desc())
                      .offset((sayfa - 1) * PAGE_SIZE).limit(PAGE_SIZE)).all()
    sources = {}
    if rows:
        for did, src in db.execute(select(Sighting.domain_id, Sighting.source)
                                   .where(Sighting.domain_id.in_([r.id for r in rows])).distinct()):
            sources.setdefault(did, []).append(src)
    counts = dict(db.execute(select(Domain.status, func.count()).group_by(Domain.status)).all())
    return render(request, "list.html", rows=rows, total=total, sources=sources, counts=counts,
                  f={"min_skor": min_skor, "kaynak": kaynak, "durum": durum, "gun": gun, "q": q, "sirala": sirala},
                  sayfa=sayfa, pages=max(1, -(-total // PAGE_SIZE)))


# ------------------------------------------------------------------ detay
@app.get("/domains/{domain_id}", response_class=HTMLResponse)
def domain_detail(request: Request, domain_id: int, db: DB, user: User):
    from app.enrich.service import related_domains

    d = db.get(Domain, domain_id)
    if d is None:
        return render(request, "error.html", message="Alan adı bulunamadı.")
    dns_hist = db.scalars(select(DnsSnapshot).where(DnsSnapshot.domain_id == d.id)
                          .order_by(DnsSnapshot.last_seen.desc()).limit(20)).all()
    ips = sorted({ip for snap in dns_hist[:1] for ip in snap.a + snap.aaaa})
    ip_infos = {i.ip: i for i in db.scalars(select(IpInfo).where(IpInfo.ip.in_(ips)))} if ips else {}
    reg = db.scalar(select(Registration).where(Registration.registered_domain == d.registered_domain)
                    .order_by(Registration.fetched_at.desc()).limit(1))
    certs = db.scalars(select(Certificate).join(DomainCert, DomainCert.cert_sha256 == Certificate.sha256)
                       .where(DomainCert.domain_id == d.id).order_by(Certificate.not_before.desc())).all()
    history = db.scalars(select(AuditLog).where(AuditLog.target == d.fqdn).order_by(AuditLog.at.desc())
                         .limit(50)).all()
    return render(request, "detail.html", d=d, dns_hist=dns_hist, ip_infos=ip_infos, reg=reg, certs=certs,
                  related=related_domains(db, d.id), history=history,
                  transitions=[s.value for s in STATUS_TRANSITIONS[DomainStatus(d.status)]],
                  sightings=d.sightings[:30])


@app.post("/domains/{domain_id}/durum")
def change_status(request: Request, domain_id: int, db: DB, user: User, durum: str = Form(...),
                  not_: str = Form("", alias="not"), beyaz_liste: str = Form(""), csrf: str = Form("")):
    auth.verify_csrf(request, csrf)
    d = db.get(Domain, domain_id)
    if d is None:
        return RedirectResponse("/", status_code=303)
    try:
        new = DomainStatus(durum)
    except ValueError:
        return render(request, "error.html", message="Geçersiz durum.")
    if new not in STATUS_TRANSITIONS[DomainStatus(d.status)]:
        return render(request, "error.html", message="Bu durum geçişine izin verilmiyor.")
    old = d.status
    d.status = new.value
    if not_.strip():
        stamp = utcnow().strftime("%Y-%m-%d %H:%M")
        d.notes = (d.notes + "\n" if d.notes else "") + f"[{stamp} {user}] {not_.strip()}"
    audit(db, request, user, "durum_degisti", d.fqdn, eski=old, yeni=new.value, not_=not_.strip())
    if new == DomainStatus.YANLIS_POZITIF and beyaz_liste == "1":
        _add_allowlist(db, request, user, d.registered_domain, f"Yanlış pozitif: {d.fqdn}")
    return RedirectResponse(f"/domains/{domain_id}", status_code=303)


@app.post("/domains/{domain_id}/zenginlestir")
def re_enrich(request: Request, domain_id: int, db: DB, user: User, csrf: str = Form("")):
    auth.verify_csrf(request, csrf)
    from app.tasks.jobs import enrich_domain

    d = db.get(Domain, domain_id)
    if d:
        enrich_domain.delay(d.id)
        audit(db, request, user, "zenginlestirme_istendi", d.fqdn)
    return RedirectResponse(f"/domains/{domain_id}", status_code=303)


def _add_allowlist(db: Session, request: Request, user: str, domain: str, reason: str) -> None:
    from app.matching.loader import invalidate

    domain = domain.strip().lower()
    if not db.scalar(select(AllowlistEntry).where(AllowlistEntry.domain == domain)):
        db.add(AllowlistEntry(domain=domain, reason=reason, created_by=user))
        audit(db, request, user, "beyaz_listeye_eklendi", domain, sebep=reason)
        invalidate()


# ------------------------------------------------------------------ manuel ekleme
@app.get("/ekle", response_class=HTMLResponse)
def add_page(request: Request, user: User):
    return render(request, "add.html", results=None)


@app.post("/ekle", response_class=HTMLResponse)
def add_domains(request: Request, db: DB, user: User, alan_adlari: str = Form(""), not_: str = Form("", alias="not"),
                csrf: str = Form("")):
    auth.verify_csrf(request, csrf)
    from app.ingest import ingest
    from app.matching.loader import get_matcher
    from app.matching.matcher import Reason
    from app.matching.normalize import clean_name
    from app.tasks.jobs import enrich_domain

    matcher = get_matcher()
    note = not_.strip()[:300] or "analist"
    results = []
    to_enrich = []
    names = [clean_name(n) for n in alan_adlari.replace(",", "\n").splitlines() if n.strip()][:200]
    for name in names:
        if "." not in name or len(name) > 253:
            results.append((name, "Geçersiz alan adı", None))
            continue
        res = ingest(db, matcher, name, "manual", raw={"not": note, "ekleyen": user}, force=True,
                     extra_reasons=[Reason("manual", 0, {"note": note})])
        if res.domain:
            db.flush()
            to_enrich.append(res.domain.id)
            audit(db, request, user, "manuel_ekleme", res.domain.fqdn, not_=note)
            results.append((name, res.message, res.domain.id))
        else:
            results.append((name, res.message, None))
    db.commit()
    for i in to_enrich:
        try:
            enrich_domain.delay(i)
        except Exception:
            log.exception("Zenginleştirme kuyruğa atılamadı")
    return render(request, "add.html", results=results)


# ------------------------------------------------------------------ kaynaklar / beyaz liste
@app.get("/kaynaklar", response_class=HTMLResponse)
def collectors_page(request: Request, db: DB, user: User):
    from app.core.config import collectors_config

    cfg = collectors_config()
    runs = {}
    for name in ("ct_stream", "crtsh", "permutations", "nrd_files"):
        runs[name] = db.scalars(select(CollectorRun).where(CollectorRun.collector == name)
                                .order_by(CollectorRun.started_at.desc()).limit(5)).all()
    return render(request, "collectors.html", cfg=cfg, runs=runs)


@app.get("/beyaz-liste", response_class=HTMLResponse)
def allowlist_page(request: Request, db: DB, user: User):
    from app.core.config import load_yaml

    entries = db.scalars(select(AllowlistEntry).order_by(AllowlistEntry.created_at.desc())).all()
    wl = load_yaml("watchlist.yaml")
    return render(request, "allowlist.html", entries=entries, official=wl.get("official_domains", []),
                  yaml_allow=wl.get("allowlist") or [])


@app.post("/beyaz-liste", response_class=HTMLResponse)
def allowlist_add(request: Request, db: DB, user: User, alan_adi: str = Form(""), sebep: str = Form(""),
                  csrf: str = Form("")):
    auth.verify_csrf(request, csrf)
    from app.matching.normalize import clean_name

    name = clean_name(alan_adi)
    if "." in name:
        _add_allowlist(db, request, user, name, sebep.strip()[:300] or "elle eklendi")
    return RedirectResponse("/beyaz-liste", status_code=303)


@app.post("/beyaz-liste/{entry_id}/sil")
def allowlist_delete(request: Request, entry_id: int, db: DB, user: User, csrf: str = Form("")):
    auth.verify_csrf(request, csrf)
    from app.matching.loader import invalidate

    e = db.get(AllowlistEntry, entry_id)
    if e:
        audit(db, request, user, "beyaz_listeden_cikarildi", e.domain)
        db.delete(e)
        invalidate()
    return RedirectResponse("/beyaz-liste", status_code=303)


@app.get("/denetim", response_class=HTMLResponse)
def audit_page(request: Request, db: DB, user: User, sayfa: int = Query(1, ge=1)):
    rows = db.scalars(select(AuditLog).order_by(AuditLog.at.desc()).offset((sayfa - 1) * 100).limit(100)).all()
    return render(request, "audit.html", rows=rows, sayfa=sayfa)
