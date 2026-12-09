"""Ortak test fikstürleri. Veritabanı testleri TEST_DATABASE_URL tanımlıysa çalışır:

    docker compose --profile test run --rm test
"""

from __future__ import annotations

import os

import pytest

TEST_DB = os.environ.get("TEST_DATABASE_URL")
if TEST_DB:
    os.environ["DATABASE_URL"] = TEST_DB
os.environ.setdefault("ADMIN_PASSWORD", "test-parola-123")
os.environ.setdefault("ADMIN_TOTP_SECRET", "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP")
os.environ.setdefault("SECRET_KEY", "test-secret-key-test-secret-key-0000")
os.environ.setdefault("REDIS_URL", "redis://127.0.0.1:1/0")  # erişilemez: bellek içi sınırlayıcı kullanılır


def _ensure_database(url: str) -> None:
    from sqlalchemy import create_engine, text
    from sqlalchemy.engine import make_url

    u = make_url(url)
    admin = create_engine(u.set(database="postgres"), isolation_level="AUTOCOMMIT")
    with admin.connect() as c:
        if not c.scalar(text("SELECT 1 FROM pg_database WHERE datname = :n"), {"n": u.database}):
            c.execute(text(f'CREATE DATABASE "{u.database}"'))
    admin.dispose()


@pytest.fixture(scope="session")
def engine():
    if not TEST_DB:
        pytest.skip("TEST_DATABASE_URL tanımlı değil (veritabanı testleri atlandı)")
    from sqlalchemy import text

    from app.core.db import get_engine
    from app.core.models import Base, Domain

    _ensure_database(TEST_DB)
    eng = get_engine()
    with eng.begin() as c:
        try:
            with c.begin_nested():
                c.execute(text("CREATE EXTENSION IF NOT EXISTS pg_trgm"))
            has_trgm = True
        except Exception:
            has_trgm = False
    if not has_trgm:
        # Yalnız pg_trgm içermeyen yerel PostgreSQL derlemeleri için test uyarlaması;
        # Docker'daki postgres:16 imajında gerçek eklenti kullanılır.
        for idx in list(Domain.__table__.indexes):
            if idx.name.endswith("_trgm"):
                Domain.__table__.indexes.discard(idx)
        with eng.begin() as c:
            c.execute(text("CREATE OR REPLACE FUNCTION similarity(text, text) RETURNS real "
                           "LANGUAGE sql IMMUTABLE AS 'SELECT 0::real'"))
    Base.metadata.drop_all(eng)
    Base.metadata.create_all(eng)
    yield eng


@pytest.fixture
def db(engine):
    from sqlalchemy import text

    from app.core.models import Base

    with engine.begin() as c:
        names = ", ".join(t.name for t in reversed(Base.metadata.sorted_tables))
        c.execute(text(f"TRUNCATE {names} RESTART IDENTITY CASCADE"))
    from app.core.db import session_scope

    with session_scope() as s:
        yield s


@pytest.fixture
def no_celery(monkeypatch):
    """Celery kuyruğuna gönderimleri yakalar."""
    from app.tasks import jobs

    sent: list[tuple[str, tuple]] = []
    monkeypatch.setattr(jobs.enrich_domain, "delay", lambda *a: sent.append(("enrich", a)))
    monkeypatch.setattr(jobs.ingest_candidate, "delay", lambda *a: sent.append(("ingest", a)))
    return sent
