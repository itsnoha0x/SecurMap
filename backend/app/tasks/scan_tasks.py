"""Celery entry points for on-demand and scheduled scans."""

from __future__ import annotations

import importlib
import os
from pathlib import Path
from typing import Callable
from uuid import UUID

from app.orchestration.scan_automation import run_automated_scan
from app.schemas.target import Target
from app.tasks.celery_app import celery_app


def _load_callable(setting: str) -> Callable | None:
    configured = os.getenv(setting, "").strip()
    if not configured:
        return None
    module_name, separator, attribute = configured.partition(":")
    if not separator or not module_name or not attribute:
        raise ValueError(f"{setting} must use 'package.module:function' format")
    return getattr(importlib.import_module(module_name), attribute)


def _output_dir() -> Path:
    configured = os.getenv("SECURMAP_OUTPUT_DIR")
    return Path(configured) if configured else Path(__file__).resolve().parents[2] / "output"


@celery_app.task(name="app.tasks.scan_tasks.execute_scan")
def execute_scan(target_id: str) -> dict:
    """Resolve a stored target via the configured loader and execute its scan."""
    try:
        requested_id = UUID(str(target_id))
        loader = _load_callable("SECURMAP_TARGET_LOADER")
        if loader is None:
            raise RuntimeError("No target store is implemented; configure SECURMAP_TARGET_LOADER=module:function")
        target_data = loader(requested_id)
        target = target_data if isinstance(target_data, Target) else Target.model_validate(target_data)
        if target.target_id != requested_id:
            raise ValueError("Target loader returned a different target_id")
        result = run_automated_scan(target, output_dir=_output_dir())
        return {"scan_id": str(result.scan_id), "target_id": str(target.target_id), "status": result.status}
    except Exception as exc:
        return {"target_id": str(target_id), "status": "failed", "error": f"{type(exc).__name__}: {exc}"}


@celery_app.task(name="app.tasks.scan_tasks.execute_enabled_targets")
def execute_enabled_targets() -> dict:
    """Schedule scans for targets supplied by the configured target registry."""
    try:
        loader = _load_callable("SECURMAP_ENABLED_TARGETS_LOADER")
        if loader is None:
            raise RuntimeError("No target registry is implemented; configure SECURMAP_ENABLED_TARGETS_LOADER=module:function")
        targets = loader()
        queued = []
        for row in targets:
            target = row if isinstance(row, Target) else Target.model_validate(row)
            queued.append(execute_scan.delay(str(target.target_id)).id)
        return {"status": "queued", "count": len(queued), "task_ids": queued}
    except Exception as exc:
        return {"status": "failed", "error": f"{type(exc).__name__}: {exc}"}
