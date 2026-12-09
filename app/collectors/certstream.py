"""Gerçek zamanlı Certificate Transparency akışı (certstream) istemcisi.

Uzun ömürlü bir süreç olarak çalışır:  python -m app.collectors.certstream
Akıştaki her alan adı süreç içinde eşleştirilir; yalnız aday olanlar Celery kuyruğuna atılır.
"""

from __future__ import annotations

import asyncio
import json
import logging
import signal
import time
from typing import Any

import websockets

from app.collectors.parsers import parse_certstream_message
from app.core.config import collectors_config, get_settings
from app.core.db import session_scope
from app.core.models import CollectorRun, utcnow
from app.matching.loader import get_matcher

log = logging.getLogger("collector.ct_stream")


class Stats:
    def __init__(self) -> None:
        self.reset()

    def reset(self) -> None:
        self.started = utcnow()
        self.messages = 0
        self.names = 0
        self.candidates = 0
        self.reconnects = 0

    def as_dict(self) -> dict[str, Any]:
        return {"messages": self.messages, "names": self.names, "candidates": self.candidates,
                "reconnects": self.reconnects}


def handle_message(raw: str | bytes, stats: Stats, dispatch) -> int:
    """Bir mesajı işler; kuyruğa atılan aday sayısını döndürür. (Test edilebilir saf mantık.)"""
    try:
        msg = json.loads(raw)
    except ValueError:
        return 0
    parsed = parse_certstream_message(msg)
    stats.messages += 1
    if not parsed:
        return 0
    domains, cert = parsed
    matcher = get_matcher()
    found = 0
    seen: set[str] = set()
    for name in domains:
        stats.names += 1
        nd_name = name.lstrip("*.").lower()
        if nd_name in seen:
            continue
        seen.add(nd_name)
        if matcher.match(nd_name).is_candidate:
            dispatch(nd_name, {"cert": cert})
            found += 1
    stats.candidates += found
    return found


def _dispatch(fqdn: str, raw: dict[str, Any]) -> None:
    from app.tasks.jobs import ingest_candidate

    ingest_candidate.delay(fqdn, "ct_stream", raw)


def _heartbeat(stats: Stats) -> None:
    try:
        with session_scope() as s:
            s.add(CollectorRun(collector="ct_stream", started_at=stats.started, finished_at=utcnow(),
                               ok=True, stats=stats.as_dict()))
    except Exception:
        log.exception("Heartbeat yazılamadı")
    stats.reset()


async def run_forever() -> None:
    cfg = collectors_config().get("ct_stream", {})
    if not cfg.get("enabled", False):
        log.warning("ct_stream devre dışı (config/collectors.yaml); bekleniyor.")
        while True:
            await asyncio.sleep(3600)
    url = cfg.get("url", "ws://certstream:8080/")
    heartbeat = 60 * int(cfg.get("heartbeat_minutes", 10))
    stats = Stats()
    last_hb = time.monotonic()
    backoff = 1.0
    while True:
        try:
            # ping_interval: sunucu 60 sn içinde ping görmezse bağlantıyı keser
            async with websockets.connect(url, ping_interval=25, ping_timeout=20, max_size=2**22,
                                          open_timeout=20) as ws:
                log.info("certstream bağlandı: %s", url)
                backoff = 1.0
                async for raw in ws:
                    handle_message(raw, stats, _dispatch)
                    if time.monotonic() - last_hb > heartbeat:
                        await asyncio.to_thread(_heartbeat, stats)
                        last_hb = time.monotonic()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            stats.reconnects += 1
            log.warning("certstream bağlantısı koptu (%s); %.0f sn sonra yeniden denenecek", exc, backoff)
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, 60)


def main() -> None:
    logging.basicConfig(level=get_settings().log_level, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    loop = asyncio.new_event_loop()
    task = loop.create_task(run_forever())
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, task.cancel)
        except NotImplementedError:  # Windows
            pass
    try:
        loop.run_until_complete(task)
    except asyncio.CancelledError:
        log.info("certstream istemcisi durduruldu")


if __name__ == "__main__":
    main()
