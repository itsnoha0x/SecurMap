"""Generate local alerts from SecurMap findings and Delta Detection events."""

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Iterable
from uuid import UUID

from app.analysis.alert_engine.rules import event_title, finding_severity, should_alert
from app.schemas.alert import Alert
from app.schemas.change_event import ChangeEvent
from app.schemas.enums import Severity
from app.schemas.finding import Finding


def _uuid(value) -> UUID | None:
    try:
        return value if isinstance(value, UUID) else UUID(str(value))
    except (TypeError, ValueError, AttributeError):
        return None


def _finding_alert(finding: Finding | dict, created_at: datetime) -> Alert | None:
    severity = finding_severity(finding)
    if severity is None or not should_alert(severity):
        return None
    finding_id = _uuid(finding.finding_id if isinstance(finding, Finding) else finding.get("finding_id"))
    asset_id = _uuid(finding.asset_id if isinstance(finding, Finding) else finding.get("asset_id"))
    if finding_id is None or asset_id is None:
        return None

    if isinstance(finding, Finding):
        title = finding.title
        status = finding.status.value
        vulnerability = finding.vulnerability
        cve_id = vulnerability.cve_id if vulnerability else None
        product = vulnerability.affected_product if vulnerability else None
        version = vulnerability.affected_version if vulnerability else None
        detail = f"Finding status: {status}."
    else:
        cve_id = finding.get("cve_id")
        product = finding.get("product")
        version = finding.get("observed_version")
        status = finding.get("status", "potential")
        title = f"{severity.value.title()} potential vulnerability"
        if cve_id:
            title += f": {cve_id}"
        detail = f"Finding status: {status}; assessment is based on passive technology evidence and is unverified."
        reason = finding.get("priority_reason")
        if reason:
            detail += f" Priority reason: {reason}"

    description_parts = [detail]
    if product:
        description_parts.append(f"Product: {product}.")
    if version:
        description_parts.append(f"Observed version: {version}.")
    if cve_id:
        description_parts.append(f"CVE: {cve_id}.")
    return Alert(
        asset_id=asset_id, finding_id=finding_id, title=title,
        description=" ".join(description_parts), severity=severity, created_at=created_at,
    )


def _event_alert(event: ChangeEvent, created_at: datetime) -> Alert | None:
    if not should_alert(event.severity):
        return None
    return Alert(
        asset_id=event.asset_id, event_id=event.event_id,
        title=event_title(event), description=event.description,
        severity=event.severity, created_at=created_at,
    )


def generate_alerts(findings: Iterable[Finding | dict] = (),
                    events: Iterable[ChangeEvent] = (), *,
                    created_at: datetime | None = None) -> list[Alert]:
    """Create new alerts for Medium-or-higher findings/events.

    Findings may be shared `Finding` objects or the dictionaries emitted by the
    vulnerability assessment module. Duplicate cause IDs are emitted once per call.
    """
    created_at = created_at or datetime.now(timezone.utc)
    if created_at.tzinfo is None:
        created_at = created_at.replace(tzinfo=timezone.utc)
    alerts: list[Alert] = []
    seen_findings: set[UUID] = set()
    seen_events: set[UUID] = set()

    for finding in findings:
        finding_id = _uuid(finding.finding_id if isinstance(finding, Finding) else finding.get("finding_id"))
        if finding_id is None or finding_id in seen_findings:
            continue
        alert = _finding_alert(finding, created_at)
        if alert is not None:
            alerts.append(alert)
            seen_findings.add(finding_id)

    for event in events:
        if event.event_id in seen_events:
            continue
        alert = _event_alert(event, created_at)
        if alert is not None:
            alerts.append(alert)
            seen_events.add(event.event_id)
    return alerts


def save_alerts(alerts: Iterable[Alert], scan_id: UUID, output_dir: Path | str) -> Path:
    """Write generated alerts under the scan directory; no external delivery occurs."""
    alert_rows = list(alerts)
    scan_dir = Path(output_dir) / str(scan_id)
    scan_dir.mkdir(parents=True, exist_ok=True)
    payload = {
        "scan_id": str(scan_id),
        "status": "completed",
        "summary": {
            "total_alerts": len(alert_rows),
            **{severity.value: sum(alert.severity == severity for alert in alert_rows)
               for severity in (Severity.critical, Severity.high, Severity.medium, Severity.low, Severity.info)},
        },
        "alerts": [alert.model_dump(mode="json") for alert in alert_rows],
    }
    output_path = scan_dir / "alerts.json"
    output_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return output_path
