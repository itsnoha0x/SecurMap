"""Small, centralized Alert Engine rules."""

from app.schemas.enums import FindingStatus, Severity

SEVERITY_RANK = {
    Severity.info: 0,
    Severity.low: 1,
    Severity.medium: 2,
    Severity.high: 3,
    Severity.critical: 4,
}
ALERT_MINIMUM_SEVERITY = Severity.medium

# Vulnerability Assessment uses these labels rather than the shared Severity enum.
VULNERABILITY_PRIORITY_SEVERITY = {
    "critical": Severity.critical,
    "high": Severity.high,
    "medium": Severity.medium,
    "needs review": Severity.medium,
    "low": Severity.low,
    "unclassified": Severity.info,
}


def should_alert(severity: Severity) -> bool:
    return SEVERITY_RANK[severity] >= SEVERITY_RANK[ALERT_MINIMUM_SEVERITY]


def finding_severity(finding) -> Severity | None:
    """Map a shared Finding or Vulnerability Assessment dictionary to alert severity."""
    if isinstance(finding, dict):
        priority = str(finding.get("risk_priority") or "").strip().casefold()
        return VULNERABILITY_PRIORITY_SEVERITY.get(priority)
    if finding.status == FindingStatus.resolved:
        return None
    return finding.severity


def event_title(event) -> str:
    event_type = event.event_type.value if hasattr(event.event_type, "value") else str(event.event_type)
    labels = {
        "asset_newly_observed": "New asset observed",
        "asset_no_longer_observed": "Asset no longer observed",
        "asset_attribute_changed": "Asset attribute changed",
        "new_vulnerability_association": "New vulnerability association",
        "certificate_expiring": "Certificate expiring",
        "source_data_stale": "Source data may be stale",
    }
    return labels.get(event_type, "Security change detected")
