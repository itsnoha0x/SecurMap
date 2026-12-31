"""Celery entry points for on-demand and scheduled scans."""

from __future__ import annotations

import importlib
import os
from pathlib import Path
from typing import Callable
from uuid import UUID
from datetime import datetime, timezone

from app.orchestration.scan_automation import run_automated_scan
from app.schemas.target import Target
from app.tasks.celery_app import celery_app


def _load_callable(setting: str, fallback: str) -> Callable:
    configured = os.getenv(setting, "").strip()
    configured = configured or fallback
    module_name, separator, attribute = configured.partition(":")
    if not separator or not module_name or not attribute:
        raise ValueError(f"{setting} must use 'package.module:function' format")
    return getattr(importlib.import_module(module_name), attribute)


def _output_dir() -> Path:
    configured = os.getenv("SECURMAP_OUTPUT_DIR")
    return Path(configured) if configured else Path(__file__).resolve().parents[2] / "output"


@celery_app.task(name="app.tasks.scan_tasks.execute_scan")
def execute_scan(target_id: str, scan_id: str | None = None, sources: list[str] | None = None) -> dict:
    """Resolve a stored target via the configured loader and execute its scan."""
    try:
        requested_id = UUID(str(target_id))
        from app.database import neo4j_store

        loader = _load_callable("SECURMAP_TARGET_LOADER", "app.database.neo4j_store:get_target")
        target_data = loader(requested_id)
        target = target_data if isinstance(target_data, Target) else Target.model_validate(target_data)
        if target.target_id != requested_id:
            raise ValueError("Target loader returned a different target_id")
        requested_scan_id = UUID(scan_id) if scan_id else None
        if requested_scan_id:
            neo4j_store.update_scan_status(requested_scan_id, "running", started_at=datetime.now(timezone.utc))
        result = run_automated_scan(target, sources, output_dir=_output_dir(), scan_id=requested_scan_id)
        neo4j_store.persist_scan_result(result, output_dir=_output_dir())
        return {"scan_id": str(result.scan_id), "target_id": str(target.target_id), "status": result.status}
    except Exception as exc:
        if scan_id:
            try:
                from app.database.neo4j_store import update_scan_status
                update_scan_status(UUID(scan_id), "failed", completed_at=datetime.now(timezone.utc),
                                   error=f"{type(exc).__name__}: {exc}")
            except Exception:
                pass
        return {"target_id": str(target_id), "status": "failed", "error": f"{type(exc).__name__}: {exc}"}


@celery_app.task(name="app.tasks.scan_tasks.execute_enabled_targets")
def execute_enabled_targets() -> dict:
    """Schedule scans for targets supplied by the configured target registry."""
    try:
        loader = _load_callable("SECURMAP_ENABLED_TARGETS_LOADER", "app.database.neo4j_store:get_enabled_targets")
        targets = loader()
        queued = []
        for row in targets:
            target = row if isinstance(row, Target) else Target.model_validate(row)
            queued.append(execute_scan.delay(str(target.target_id)).id)
        return {"status": "queued", "count": len(queued), "task_ids": queued}
    except Exception as exc:
        return {"status": "failed", "error": f"{type(exc).__name__}: {exc}"}
