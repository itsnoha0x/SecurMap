import json
from datetime import datetime, timezone
from uuid import uuid4

from app.analysis.vulnerability_assessment.service import AssessmentResult
from app.orchestration.scan_automation import find_previous_scan, run_automated_scan
from app.orchestration.scan_orchestrator import ScanResult, StageResult
from app.schemas.target import Target


NOW = datetime(2026, 12, 17, tzinfo=timezone.utc)


def target():
    return Target(organization_id=uuid4(), name="example.test", authorized_domains=["example.test"])


def scan_result(target_obj, status="completed", scan_id=None):
    return ScanResult(
        scan_id=scan_id or uuid4(), target=target_obj, status=status, assets=[], observations=[],
        stages={"discovery": StageResult("completed"), "service_identification": StageResult("skipped"),
                "network_intelligence": StageResult("skipped"), "vulnerability_assessment": StageResult("completed")},
        failures={}, statistics={}, started_at=NOW, completed_at=NOW,
        vulnerability_assessment=AssessmentResult(scan_id=scan_id or uuid4(), status="completed"),
    )


def test_previous_snapshot_loads_validated_same_target_completed_only(tmp_path):
    target_obj = target()
    old = scan_result(target_obj)
    other = scan_result(target())
    partial = scan_result(target_obj, "partial")
    for result in (old, other, partial):
        directory = tmp_path / str(result.scan_id)
        directory.mkdir()
        (directory / "scan_summary.json").write_text(json.dumps(result.to_dict()), encoding="utf-8")

    loaded = find_previous_scan(target_obj, tmp_path)
    assert loaded is not None
    assert loaded.scan_id == old.scan_id
    assert loaded.target.target_id == target_obj.target_id


def test_automated_scan_creates_baseline_delta_alert_artifacts_and_final_summary(tmp_path):
    target_obj = target()
    current = scan_result(target_obj)
    result = run_automated_scan(
        target_obj, output_dir=tmp_path,
        scan_runner=lambda *args, **kwargs: current,
        previous_scan_loader=lambda *args: None,
    )

    scan_dir = tmp_path / str(current.scan_id)
    assert result is current
    assert result.status == "completed"
    assert result.stages["delta_detection"].status == "baseline"
    assert result.stages["alert_engine"].details == {"alerts": 0}
    assert json.loads((scan_dir / "delta_detection.json").read_text()) ["status"] == "baseline"
    assert json.loads((scan_dir / "alerts.json").read_text())["summary"]["total_alerts"] == 0
    assert json.loads((scan_dir / "scan_summary.json").read_text())["stages"]["delta_detection"]["status"] == "baseline"


def test_automation_marks_scan_partial_when_delta_or_alert_processing_fails(tmp_path, monkeypatch):
    import app.orchestration.scan_automation as automation

    current = scan_result(target())
    def fail(*args, **kwargs):
        raise RuntimeError("delta failure")
    monkeypatch.setattr(automation, "compare_scans", fail)
    result = run_automated_scan(
        current.target, output_dir=tmp_path,
        scan_runner=lambda *args, **kwargs: current,
        previous_scan_loader=lambda *args: None,
    )
    summary = json.loads((tmp_path / str(current.scan_id) / "scan_summary.json").read_text())
    assert result.status == "partial"
    assert result.stages["delta_detection"].status == "failed"
    assert "delta_detection" in result.failures
    assert summary["status"] == "partial"

