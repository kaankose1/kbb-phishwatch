"""Ortam değişkenleri (.env) ve YAML yapılandırma dosyalarının yüklenmesi."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml
from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    database_url: str = "postgresql+psycopg://phishwatch:phishwatch@postgres:5432/phishwatch"
    redis_url: str = "redis://redis:6379/0"

    config_dir: Path = BASE_DIR / "config"

    # DNS sorguları için özyinelemeli çözümleyici (Compose içindeki unbound)
    dns_resolver: str = "172.30.20.53"
    dns_timeout: float = 4.0

    # Panel
    secret_key: str = "degistirin-bu-anahtar-gizli-olmali"  # noqa: S105
    admin_username: str = "admin"
    admin_password: str = ""
    admin_totp_secret: str = ""
    session_max_age_hours: int = 8
    cookie_secure: bool = False

    http_user_agent: str = "kbb-phishwatch/0.1 (kurum ici guvenlik izleme)"

    log_level: str = "INFO"


@lru_cache
def get_settings() -> Settings:
    return Settings()


def load_yaml(name: str) -> dict[str, Any]:
    path = get_settings().config_dir / name
    with path.open(encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


@lru_cache
def collectors_config() -> dict[str, Any]:
    return load_yaml("collectors.yaml")
