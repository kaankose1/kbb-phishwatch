"""Periyodik çalışan collector'lar: crt.sh, permütasyon (typo/combosquat) taraması, NRD dosyaları."""

from __future__ import annotations

import asyncio
import logging
import shutil
import time
from datetime import timedelta
from pathlib import Path
from typing import Any

import dns.asyncresolver
import dns.exception
import dns.resolver
import httpx
from sqlalchemy import or_, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert

from app.collectors.base import Collector
from app.collectors.parsers import parse_crtsh, parse_domain_lines
from app.core.config import get_settings, load_yaml
from app.core.db import session_scope
from app.core.models import Permutation, utcnow
from app.matching.loader import get_matcher
from app.matching.matcher import Reason
from app.matching.normalize import normalize
from app.matching.permutations import combosquats, typosquats

log = logging.getLogger(__name__)


def submit(fqdn: str, source: str, raw: dict[str, Any] | None = None,
           extra_reasons: list[Reason] | None = None, force: bool = False) -> bool:
    """Adayı doğrudan işler; yeni ise zenginleştirme kuyruğuna atar. Aday olduysa True."""
    from app.ingest import ingest
    from app.tasks.jobs import enrich_domain

    with session_scope() as s:
        res = ingest(s, get_matcher(), fqdn, source, raw=raw, extra_reasons=extra_reasons, force=force)
        domain_id = res.domain.id if res.domain else None
        is_new = res.is_new
    if domain_id and is_new:
        enrich_domain.delay(domain_id)
    return domain_id is not None


# --------------------------------------------------------------------------- crt.sh
class CrtShCollector(Collector):
    name = "crtsh"

    def run(self) -> dict[str, Any]:
        settings = get_settings()
        matcher = get_matcher()
        stats = {"queries": 0, "names": 0, "candidates": 0, "errors": 0}
        timeout = float(self.config.get("timeout_seconds", 90))
        with httpx.Client(timeout=timeout, headers={"User-Agent": settings.http_user_agent}) as client:
            for q in self.config.get("queries", []):
                stats["queries"] += 1
                entries = self._fetch(client, q)
                if entries is None:
                    stats["errors"] += 1
                    continue
                seen: set[str] = set()
                for name, cert in parse_crtsh(entries, int(self.config.get("lookback_days", 3))):
                    if name in seen:
                        continue
                    seen.add(name)
                    stats["names"] += 1
                    if matcher.match(name).is_candidate and submit(name, "crtsh", raw={"crtsh": cert}):
                        stats["candidates"] += 1
        return stats

    @staticmethod
    def _fetch(client: httpx.Client, q: str, attempts: int = 3) -> list[dict[str, Any]] | None:
        """crt.sh sık sık 502/zaman aşımı verir: artan beklemeyle yeniden dener."""
        for i in range(attempts):
            try:
                resp = client.get("https://crt.sh/", params={"q": q, "output": "json", "exclude": "expired"})
                resp.raise_for_status()
                return resp.json()
            except (httpx.HTTPError, ValueError) as exc:
                log.warning("crt.sh sorgusu başarısız (%s, deneme %d/%d): %s", q, i + 1, attempts, exc)
                if i < attempts - 1:
                    time.sleep(10 * (i + 1))
        return None


# --------------------------------------------------------------------------- DNS varlık kontrolü
async def _exists(resolver: dns.asyncresolver.Resolver, name: str) -> bool | None:
    """NXDOMAIN -> False; kayıt var / NODATA -> True; zaman aşımı -> None (bilinmiyor)."""
    for rtype in ("NS", "A"):
        try:
            await resolver.resolve(name, rtype)
            return True
        except dns.resolver.NXDOMAIN:
            return False
        except dns.resolver.NoAnswer:
            continue
        except (dns.resolver.NoNameservers, dns.exception.Timeout, dns.resolver.LifetimeTimeout):
            return None
    return True  # NODATA: alan adı kayıtlı ama A/NS yok


async def resolve_many(names: list[str], concurrency: int) -> dict[str, bool | None]:
    settings = get_settings()
    resolver = dns.asyncresolver.Resolver(configure=False)
    resolver.nameservers = [settings.dns_resolver]
    resolver.lifetime = settings.dns_timeout
    sem = asyncio.Semaphore(concurrency)
    results: dict[str, bool | None] = {}

    async def one(n: str) -> None:
        async with sem:
            results[n] = await _exists(resolver, n)

    await asyncio.gather(*(one(n) for n in names))
    return results


# --------------------------------------------------------------------------- typo/combosquat
class PermutationCollector(Collector):
    name = "permutations"

    def generate(self) -> list[Any]:
        topics = load_yaml("watchlist.yaml").get("topics", [])
        tlds = self.config.get("tlds", [])
        cands = list(typosquats(self.config.get("typo_labels", []), tlds))
        cands += list(combosquats(self.config.get("combo_anchors", []), topics,
                                  self.config.get("separators", ["", "-"]), tlds))
        unique: dict[str, Any] = {}
        for c in cands:
            unique.setdefault(c.domain, c)
        return list(unique.values())

    def run(self) -> dict[str, Any]:
        matcher = get_matcher()
        cands = [c for c in self.generate() if not matcher.exclusion(normalize(c.domain))]
        interval = timedelta(minutes=int(self.config.get("interval_minutes", 360)))
        with session_scope() as s:
            for i in range(0, len(cands), 1000):
                chunk = cands[i: i + 1000]
                s.execute(pg_insert(Permutation).values([
                    {"candidate": c.domain, "kind": c.kind, "base": c.base, "algo": c.algo} for c in chunk
                ]).on_conflict_do_nothing(index_elements=["candidate"]))
            cutoff = utcnow() - interval * 0.9
            due = set(s.scalars(select(Permutation.candidate).where(
                or_(Permutation.last_checked.is_(None), Permutation.last_checked < cutoff))))
        by_name = {c.domain: c for c in cands if c.domain in due}
        results = asyncio.run(resolve_many(list(by_name), int(self.config.get("concurrency", 100))))

        stats = {"generated": len(cands), "checked": len(results), "registered": 0, "candidates": 0,
                 "unknown": sum(1 for v in results.values() if v is None)}
        now = utcnow()
        with session_scope() as s:
            for flag in (True, False):
                names = [n for n, v in results.items() if v is flag]
                for i in range(0, len(names), 1000):
                    s.execute(update(Permutation).where(Permutation.candidate.in_(names[i: i + 1000]))
                              .values(last_checked=now, registered=flag))
        for name, exists in results.items():
            if not exists:
                continue
            stats["registered"] += 1
            c = by_name[name]
            rule = c.kind
            weight = matcher.rules.w(rule)
            detail = {"base": c.base, "algo": c.algo} if rule == "typosquat" else {"base": c.base}
            if submit(name, rule, raw={"permutation": detail}, extra_reasons=[Reason(rule, weight, detail)]):
                stats["candidates"] += 1
        return stats


# --------------------------------------------------------------------------- NRD
class NrdAdapter:
    """NRD (yeni kayıtlı alan adı) kaynağı arayüzü. Yeni bir ücretli/ücretsiz feed eklemek için
    bu sınıftan türetip `fetch()` metodunu yazın ve NrdCollector.adapters listesine ekleyin."""

    name = "base"

    def fetch(self) -> list[tuple[str, list[str]]]:
        """[(parti_adı, [alan adları])] döndürür."""
        raise NotImplementedError

    def done(self, batch: str) -> None:
        """Parti başarıyla işlendiğinde çağrılır."""


class FileNrdAdapter(NrdAdapter):
    """Klasöre bırakılan .txt/.csv dosyalarını okur, işlenince islenen/ altına taşır."""

    name = "dosya"

    def __init__(self, directory: str):
        self.dir = Path(directory)

    def fetch(self) -> list[tuple[str, list[str]]]:
        if not self.dir.is_dir():
            return []
        out = []
        for f in sorted(self.dir.glob("*")):
            if f.is_file() and f.suffix.lower() in {".txt", ".csv"}:
                out.append((str(f), list(parse_domain_lines(f.read_text(encoding="utf-8", errors="ignore")))))
        return out

    def done(self, batch: str) -> None:
        target = self.dir / "islenen"
        target.mkdir(exist_ok=True)
        shutil.move(batch, target / Path(batch).name)


class NrdCollector(Collector):
    name = "nrd_files"

    def adapters(self) -> list[NrdAdapter]:
        return [FileNrdAdapter(self.config.get("directory", "/data/nrd"))]

    def run(self) -> dict[str, Any]:
        matcher = get_matcher()
        stats = {"batches": 0, "names": 0, "candidates": 0}
        for adapter in self.adapters():
            for batch, names in adapter.fetch():
                stats["batches"] += 1
                for name in names:
                    stats["names"] += 1
                    if matcher.match(name).is_candidate and submit(name, "nrd", raw={"nrd": adapter.name,
                                                                                     "batch": Path(batch).name}):
                        stats["candidates"] += 1
                adapter.done(batch)
        return stats


COLLECTORS: dict[str, type[Collector]] = {
    CrtShCollector.name: CrtShCollector,
    PermutationCollector.name: PermutationCollector,
    NrdCollector.name: NrdCollector,
}
