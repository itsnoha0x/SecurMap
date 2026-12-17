"""Celery task registration and configuration tests without a Redis broker."""

import importlib
import sys
import types


class FakeTask:
    def __init__(self, function, name):
        self.run = function
        self.name = name

    def __call__(self, *args, **kwargs):
        return self.run(*args, **kwargs)

    def delay(self, *args, **kwargs):
        return types.SimpleNamespace(id="fake-task-id", args=args, kwargs=kwargs)


class FakeCelery:
    def __init__(self, *args, **kwargs):
        self.conf = {}

    def task(self, *, name):
        return lambda function: FakeTask(function, name)


def import_task_modules(monkeypatch):
    celery = types.ModuleType("celery")
    celery.Celery = FakeCelery
    schedules = types.ModuleType("celery.schedules")
    schedules.crontab = lambda **kwargs: ("crontab", kwargs)
    monkeypatch.setitem(sys.modules, "celery", celery)
    monkeypatch.setitem(sys.modules, "celery.schedules", schedules)
    for name in ("app.tasks.scan_tasks", "app.tasks.celery_app"):
        sys.modules.pop(name, None)
    return importlib.import_module("app.tasks.scan_tasks"), importlib.import_module("app.tasks.celery_app")


def test_celery_daily_beat_schedule_is_configured_without_redis(monkeypatch):
    tasks, celery_app = import_task_modules(monkeypatch)
    assert celery_app.celery_app.conf["beat_schedule"]["securmap-daily-enabled-target-scans"]["task"] == tasks.execute_enabled_targets.name
    assert celery_app.celery_app.conf["beat_schedule"]["securmap-daily-enabled-target-scans"]["schedule"] == ("crontab", {"hour": 2, "minute": 0})


def test_execute_scan_reports_missing_target_registry(monkeypatch):
    tasks, _ = import_task_modules(monkeypatch)
    monkeypatch.delenv("SECURMAP_TARGET_LOADER", raising=False)
    from uuid import uuid4

    response = tasks.execute_scan(str(uuid4()))
    assert response["status"] == "failed"
    assert "no target store is implemented" in response["error"].lower()


def test_scheduled_task_queues_each_registry_target(monkeypatch):
    tasks, _ = import_task_modules(monkeypatch)
    from app.schemas.target import Target
    from uuid import uuid4

    target = Target(organization_id=uuid4(), name="example.test", authorized_domains=["example.test"])
    monkeypatch.setattr(tasks, "_load_callable", lambda setting: (lambda: [target]))
    result = tasks.execute_enabled_targets()
    assert result == {"status": "queued", "count": 1, "task_ids": ["fake-task-id"]}
