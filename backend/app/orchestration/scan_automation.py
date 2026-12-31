"""Automated full scan pipeline and JSON-backed scan history."""

from __future__ import annotations

from datetime import datetime
import json
from pathlib import Path
from typing import Callable
from uuid import UUID

from app.analysis.alert_engine.service import generate_alerts, save_alerts
from app.analysis.delta_detection.service import compare_scans, save_delta_result
from app.orchestration.scan_orchestrator import (
    ScanResult,
    StageResult,
    run_scan,
    save_scan_result,
)
from app.schemas.asset import Asset
from app.schemas.observation import Observation
from app.schemas.target import Target
from app.analysis.attribution.service import AttributionRun
from app.analysis.vulnerability_assessment.service import AssessmentResult


def load_scan_snapshot(path: Path | str) -> ScanResult:
    """Load and validate the canonical scan summary snapshot."""
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    stages = {name: StageResult(**row) for name, row in payload["stages"].items()}
    assessment_payload = payload.get("vulnerability_assessment")
    assessment = None
    if assessment_payload:
        assessment = AssessmentResult(
            scan_id=UUID(assessment_payload["scan_id"]),
            status=assessment_payload["status"],
            summary=assessment_payload.get("summary", {}),
            findings=assessment_payload.get("findings", []),
            skipped_assets=assessment_payload.get("skipped_assets", []),
            unmatched_technologies=assessment_payload.get("unmatched_technologies", []),
            sources=assessment_payload.get("sources", {}),
            errors=assessment_payload.get("errors", []),
            assessed_at=datetime.fromisoformat(assessment_payload["assessed_at"]),
        )
    return ScanResult(
        scan_id=UUID(payload["scan_id"]), target=Target.model_validate(payload["target"]),
        status=payload["status"], assets=[Asset.model_validate(row) for row in payload["assets"]],
        observations=[Observation.model_validate(row) for row in payload["observations"]],
        stages=stages, failures=payload.get("failures", {}), statistics=payload.get("statistics", {}),
        started_at=datetime.fromisoformat(payload["started_at"]),
        completed_at=datetime.fromisoformat(payload["completed_at"]),
        attribution=AttributionRun.model_validate(payload["attribution"]) if payload.get("attribution") else None,
        vulnerability_assessment=assessment,
    )


def find_previous_scan(target: Target, output_dir: Path | str) -> ScanResult | None:
    """Find the newest valid completed snapshot for exactly this target."""
    root = Path(output_dir)
    candidates: list[ScanResult] = []
    if not root.exists():
        return None
    for summary in root.glob("*/scan_summary.json"):
        try:
            scan = load_scan_snapshot(summary)
        except (OSError, ValueError, KeyError, TypeError):
            continue
        if (scan.status == "completed"
                and scan.target.target_id == target.target_id
                and scan.target.organization_id == target.organization_id):
            candidates.append(scan)
    return max(candidates, key=lambda scan: scan.completed_at, default=None)


def run_automated_scan(
    target: Target,
    sources: list[str] | None = None,
    *,
    output_dir: Path | str,
    scan_id: UUID | None = None,
    scan_runner: Callable = run_scan,
    previous_scan_loader: Callable[[Target, Path | str], ScanResult | None] = find_previous_scan,
    **scan_options,
) -> ScanResult:
    """Run discovery through alerts, preserving partial outcomes in the scan."""
    previous_error = None
    try:
        previous = previous_scan_loader(target, output_dir)
    except Exception as exc:
        previous = None
        previous_error = f"{type(exc).__name__}: {exc}"
    if scan_id is not None:
        scan_options["scan_id"] = scan_id
    result = scan_runner(target, sources, **scan_options)
    events = []
    try:
        if previous_error:
            raise RuntimeError(f"Could not load previous scan: {previous_error}")
        delta = compare_scans(previous, result)
        events = delta.events
        save_delta_result(delta, output_dir)
        result.stages["delta_detection"] = StageResult(
            delta.status, details={**delta.summary, "previous_scan_id": str(delta.previous_scan_id) if delta.previous_scan_id else None,
                                   "warnings": delta.warnings},
        )
    except Exception as exc:
        error = f"{type(exc).__name__}: {exc}"
        result.stages["delta_detection"] = StageResult("failed", errors={"delta_detection": error})
        result.failures["delta_detection"] = {"delta_detection": error}
    try:
        findings = result.vulnerability_assessment.findings if result.vulnerability_assessment else []
        alerts = generate_alerts(findings, events)
        save_alerts(alerts, result.scan_id, output_dir)
        result.stages["alert_engine"] = StageResult("completed", details={"alerts": len(alerts)})
    except Exception as exc:
        error = f"{type(exc).__name__}: {exc}"
        result.stages["alert_engine"] = StageResult("failed", errors={"alert_engine": error})
        result.failures["alert_engine"] = {"alert_engine": error}
    if any(stage.status in {"partial", "failed"} for stage in result.stages.values()):
        if result.status == "completed":
            result.status = "partial"
    result.completed_at = datetime.now(result.completed_at.tzinfo)
    save_scan_result(result, output_dir)
    return result
