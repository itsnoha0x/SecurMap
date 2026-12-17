import json
from datetime import datetime, timezone
from uuid import UUID, uuid4

import pytest
from pydantic import ValidationError

from app.analysis.alert_engine.service import generate_alerts, save_alerts
from app.schemas.alert import Alert
from app.schemas.change_event import ChangeEvent
from app.schemas.enums import AlertStatus, EventType, Severity

NOW = datetime(2026, 12, 17, 12, 30, tzinfo=timezone.utc)


def va_finding(priority="High", **overrides):
    return {
        "finding_id": str(uuid4()),
        "asset_id": str(uuid4()),
        "cve_id": "CVE-2025-1234",
        "product": "nginx",
        "observed_version": "1.25.0",
        "risk_priority": priority,
        "priority_reason": "CVSS baseline High (8.0).",
        "status": "potential",
        **overrides,
    }


def change_event(event_type=EventType.asset_attribute_changed, severity=Severity.medium, **overrides):
    return ChangeEvent(
        scan_id=uuid4(),
        asset_id=uuid4(),
        event_type=event_type,
        severity=severity,
        description="Observed change for testing.",
        detected_at=NOW,
        **overrides,
    )


@pytest.mark.parametrize("priority, expected", [("Critical", "critical"), ("High", "high")])
def test_critical_and_high_vulnerability_findings_alert(priority, expected):
    finding = va_finding(priority)
    alerts = generate_alerts([finding], created_at=NOW)
    assert len(alerts) == 1
    assert alerts[0].severity.value == expected
    assert alerts[0].finding_id == UUID(finding["finding_id"])


@pytest.mark.parametrize("priority, expected_count, expected_severity", [
    ("Medium", 1, "medium"),
    ("Low", 0, None),
    ("Needs Review", 1, "medium"),
    ("Unclassified", 0, None),
])
def test_medium_and_lower_vulnerability_priorities(priority, expected_count, expected_severity):
    alerts = generate_alerts([va_finding(priority)], created_at=NOW)
    assert len(alerts) == expected_count
    if alerts:
        assert alerts[0].severity.value == expected_severity


def test_new_asset_event_alerts_only_when_severity_meets_rule():
    event = change_event(EventType.asset_newly_observed, Severity.medium)
    alerts = generate_alerts(events=[event], created_at=NOW)
    assert len(alerts) == 1
    assert alerts[0].event_id == event.event_id
    assert alerts[0].title == "New asset observed"

    info_event = change_event(EventType.asset_newly_observed, Severity.info)
    assert generate_alerts(events=[info_event], created_at=NOW) == []


def test_asset_attribute_change_event_alerts_at_medium_severity():
    event = change_event(EventType.asset_attribute_changed, Severity.medium)
    alert, = generate_alerts(events=[event], created_at=NOW)
    assert alert.event_id == event.event_id
    assert alert.title == "Asset attribute changed"
    assert alert.severity == Severity.medium


def test_intentionally_low_severity_change_is_ignored_and_unknown_type_is_rejected():
    ignored = change_event(EventType.source_data_stale, Severity.low)
    assert generate_alerts(events=[ignored], created_at=NOW) == []
    with pytest.raises(ValidationError):
        change_event("unsupported_event_type", Severity.critical)


def test_duplicate_events_produce_one_alert():
    event = change_event(EventType.asset_attribute_changed, Severity.high)
    duplicate = event.model_copy(update={"description": "duplicate payload"})
    alerts = generate_alerts(events=[event, duplicate], created_at=NOW)
    assert len(alerts) == 1
    assert alerts[0].event_id == event.event_id


def test_finding_and_event_alerts_reference_their_cause():
    finding = va_finding("Critical")
    event = change_event(EventType.new_vulnerability_association, Severity.high)
    alerts = generate_alerts([finding], [event], created_at=NOW)
    finding_alert = next(alert for alert in alerts if alert.finding_id)
    event_alert = next(alert for alert in alerts if alert.event_id)
    assert str(finding_alert.finding_id) == finding["finding_id"]
    assert finding_alert.event_id is None
    assert event_alert.event_id == event.event_id
    assert event_alert.finding_id is None


def test_generated_alerts_have_required_fields_and_validate_against_schema():
    finding = va_finding("High")
    event = change_event(EventType.asset_attribute_changed, Severity.medium)
    alerts = generate_alerts([finding], [event], created_at=NOW)
    assert len(alerts) == 2
    for alert in alerts:
        assert isinstance(alert, Alert)
        assert alert.asset_id
        assert alert.title
        assert alert.description
        assert alert.severity in {Severity.medium, Severity.high}
        assert alert.status == AlertStatus.new
        assert alert.created_at == NOW
        assert Alert.model_validate(alert.model_dump()) == alert


def test_generated_json_uses_scan_output_structure(tmp_path):
    finding = va_finding("Critical")
    alert, = generate_alerts([finding], created_at=NOW)
    scan_id = uuid4()
    path = save_alerts([alert], scan_id, tmp_path / "output")
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert path.name == "alerts.json"
    assert path.parent.name == str(scan_id)
    assert payload["scan_id"] == str(scan_id)
    assert payload["status"] == "completed"
    assert payload["summary"] == {
        "total_alerts": 1, "critical": 1, "high": 0, "medium": 0, "low": 0, "info": 0,
    }
    assert payload["alerts"][0]["finding_id"] == finding["finding_id"]
    assert payload["alerts"][0]["status"] == "new"


def test_empty_inputs_return_empty_alerts_and_serialize():
    assert generate_alerts(created_at=NOW) == []


@pytest.mark.parametrize("finding", [
    {"finding_id": "not-a-uuid", "asset_id": str(uuid4()), "risk_priority": "Critical"},
    {"finding_id": str(uuid4()), "asset_id": "not-a-uuid", "risk_priority": "Critical"},
    {"risk_priority": "Critical"},
    {"finding_id": str(uuid4()), "asset_id": str(uuid4()), "risk_priority": "not-a-priority"},
])
def test_missing_or_invalid_finding_data_is_skipped_safely(finding):
    assert generate_alerts([finding], created_at=NOW) == []
