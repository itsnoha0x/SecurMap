"""Celery application and daily scan schedule."""

import os

from celery import Celery
from celery.schedules import crontab
from dotenv import load_dotenv


# Load configuration before reading settings and constructing the Celery app.
load_dotenv(override=False)

broker_url = os.getenv("CELERY_BROKER_URL", os.getenv("REDIS_URL", "redis://localhost:6379/0"))
result_backend = os.getenv("CELERY_RESULT_BACKEND", broker_url)
hour = int(os.getenv("SECURMAP_DAILY_SCAN_HOUR", "2"))
minute = int(os.getenv("SECURMAP_DAILY_SCAN_MINUTE", "0"))
timezone = os.getenv("SECURMAP_TIMEZONE", "UTC")

celery_app = Celery(
    "securmap",
    broker=broker_url,
    backend=result_backend,
    include=["app.tasks.scan_tasks"],
)
celery_app.conf.update(
    timezone=timezone,
    enable_utc=True,
    beat_schedule={
        "securmap-daily-enabled-target-scans": {
            "task": "app.tasks.scan_tasks.execute_enabled_targets",
            "schedule": crontab(hour=hour, minute=minute),
        },
    },
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
)
