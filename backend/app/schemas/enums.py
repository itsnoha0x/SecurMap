"""Valeurs contrôlées partagées (cahier des charges, section 3.6)."""
from enum import Enum


class Severity(str, Enum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    info = "info"


class FindingStatus(str, Enum):
    potential = "potential"
    unverified = "unverified"
    confirmed_by_source = "confirmed_by_source"
    resolved = "resolved"


class ScanStatus(str, Enum):
    pending = "pending"
    running = "running"
    completed = "completed"
    partial = "partial"
    failed = "failed"
    cancelled = "cancelled"


class AlertStatus(str, Enum):
    new = "new"
    acknowledged = "acknowledged"
    dismissed = "dismissed"


class EventType(str, Enum):
    asset_newly_observed = "asset_newly_observed"
    asset_no_longer_observed = "asset_no_longer_observed"
    asset_attribute_changed = "asset_attribute_changed"
    new_vulnerability_association = "new_vulnerability_association"
    certificate_expiring = "certificate_expiring"
    source_data_stale = "source_data_stale"
