"""Collector arayüzü ve çalıştırma kaydı."""

from __future__ import annotations

import logging
import traceback
from abc import ABC, abstractmethod
from typing import Any

from app.core.config import collectors_config
from app.core.db import session_scope
from app.core.models import CollectorRun, utcnow

log = logging.getLogger(__name__)


class Collector(ABC):
    """Her keşif kaynağı bağımsız bir collector'dır. config/collectors.yaml içinde
    kendi adıyla bir bölümü ve `enabled` anahtarı bulunur."""

    name: str = ""

    def __init__(self, config: dict[str, Any] | None = None):
        self.config = config if config is not None else collectors_config().get(self.name, {})

    @property
    def enabled(self) -> bool:
        return bool(self.config.get("enabled", False))

    @abstractmethod
    def run(self) -> dict[str, Any]:
        """Bir tur çalışır, istatistik sözlüğü döndürür."""

    def execute(self) -> dict[str, Any]:
        if not self.enabled:
            return {"skipped": "devre dışı"}
        with session_scope() as s:
            run = CollectorRun(collector=self.name, started_at=utcnow())
            s.add(run)
            s.flush()
            run_id = run.id
        stats: dict[str, Any] = {}
        error = None
        try:
            stats = self.run()
        except Exception as exc:
            error = f"{exc}\n{traceback.format_exc(limit=5)}"
            log.exception("%s collector hatası", self.name)
        with session_scope() as s:
            run = s.get(CollectorRun, run_id)
            run.finished_at = utcnow()
            run.ok = error is None
            run.stats = stats
            run.error = error
        return stats
