from __future__ import annotations

from datetime import timedelta

from celery import Celery
from celery.signals import worker_ready

from app.core.config import collectors_config, get_settings

settings = get_settings()

celery_app = Celery("phishwatch", broker=settings.redis_url, include=["app.tasks.jobs"])
celery_app.conf.update(
    task_ignore_result=True,
    task_acks_late=True,
    worker_prefetch_multiplier=4,
    task_default_queue="default",
    task_routes={
        "app.tasks.jobs.enrich_domain": {"queue": "enrich"},
        "app.tasks.jobs.run_collector": {"queue": "discovery"},
    },
    timezone="Europe/Istanbul",
    broker_connection_retry_on_startup=True,
)


def _schedule() -> dict:
    cfg = collectors_config()
    sched = {}
    for name in ("crtsh", "permutations", "nrd_files"):
        c = cfg.get(name, {})
        if c.get("enabled"):
            sched[f"collector-{name}"] = {
                "task": "app.tasks.jobs.run_collector",
                "schedule": timedelta(minutes=int(c.get("interval_minutes", 60))),
                "args": (name,),
            }
    r = cfg.get("reenrich", {})
    if r.get("enabled"):
        sched["reenrich"] = {
            "task": "app.tasks.jobs.reenrich_due",
            "schedule": timedelta(minutes=int(r.get("interval_minutes", 60))),
        }
    return sched


celery_app.conf.beat_schedule = _schedule()


@worker_ready.connect
def _initial_runs(sender=None, **_kwargs) -> None:
    """Zamanlayıcı ilk turu aralık dolunca çalıştırır; kurulumdan hemen sonra da bir tur başlat."""
    for i, entry in enumerate(celery_app.conf.beat_schedule.values()):
        sender.app.send_task(entry["task"], args=entry.get("args", ()), countdown=30 + 30 * i)
