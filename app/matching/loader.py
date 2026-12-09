"""Matcher örneğini YAML + veritabanındaki beyaz liste ile oluşturur (kısa süreli önbellekli)."""

from __future__ import annotations

import logging
import threading
import time

from app.core.config import load_yaml
from app.matching.matcher import Matcher, Rules, Watchlist

log = logging.getLogger(__name__)

_lock = threading.Lock()
_cache: tuple[float, Matcher] | None = None
TTL_SECONDS = 60


def _db_allowlist() -> list[str]:
    try:
        from sqlalchemy import select

        from app.core.db import session_scope
        from app.core.models import AllowlistEntry

        with session_scope() as s:
            return list(s.scalars(select(AllowlistEntry.domain)))
    except Exception as exc:  # DB henüz hazır değilse YAML ile devam et
        log.warning("Beyaz liste veritabanından okunamadı: %s", exc)
        return []


def build_matcher(with_db: bool = True) -> Matcher:
    wl = Watchlist.from_dict(load_yaml("watchlist.yaml"), _db_allowlist() if with_db else ())
    rules = Rules.from_dict(load_yaml("discovery_rules.yaml"))
    return Matcher(wl, rules)


def get_matcher() -> Matcher:
    global _cache
    with _lock:
        if _cache is None or time.monotonic() - _cache[0] > TTL_SECONDS:
            _cache = (time.monotonic(), build_matcher())
        return _cache[1]


def invalidate() -> None:
    global _cache
    with _lock:
        _cache = None
