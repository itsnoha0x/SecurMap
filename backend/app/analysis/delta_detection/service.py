"""Conservative, source-aware comparison of two completed scan snapshots."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import ipaddress
import json
from pathlib import Path
from typing import Any
from uuid import UUID

from app.orchestration.scan_orchestrator import ScanResult
from app.schemas.asset import Asset, AssetType
from app.schemas.change_event import ChangeEvent
from app.schemas.enums import EventType, Severity


@dataclass
class DeltaDetectionResult:
    current_scan_id: UUID
    previous_scan_id: UUID | None
    comparison_timestamp: datetime
    status: str
    summary: dict[str, int]
    events: list[ChangeEvent] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "current_scan_id": str(self.current_scan_id),
            "previous_scan_id": str(self.previous_scan_id) if self.previous_scan_id else None,
            "comparison_timestamp": self.comparison_timestamp.isoformat(),
            "status": self.status,
            "summary": self.summary,
            "events": [event.model_dump(mode="json") for event in self.events],
            "warnings": self.warnings,
        }


def _normalized_value(asset: Asset) -> str:
    value = asset.value.strip()
    if asset.asset_type in {AssetType.domain, AssetType.subdomain}:
        return value.casefold().rstrip(".")
    if asset.asset_type == AssetType.ip_address:
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            return value
    return value


def asset_identity(asset: Asset) -> tuple[str, str]:
    """Stable identity that does not depend on generated UUIDs."""
    kind = asset.asset_type.value if isinstance(asset.asset_type, AssetType) else str(asset.asset_type)
    return kind, _normalized_value(asset)


def _identity_text(identity: tuple[str, str]) -> str:
    return f"{identity[0]}:{identity[1]}"


def _asset_map(scan: ScanResult) -> dict[tuple[str, str], Asset]:
    return {asset_identity(asset): asset for asset in scan.assets}


def _stage(scan: ScanResult, name: str):
    return scan.stages.get(name)


def _ip_key(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return value.strip()


def _discovery_source_status(scan: ScanResult, source_name: str) -> str | None:
    stage = _stage(scan, "discovery")
    if stage is None:
        return None
    successes = [str(item) for item in stage.details.get("sources_succeeded", [])
                 if str(item).split("@", 1)[0] == source_name]
    failures = [str(key) for key in stage.errors
                if str(key).split("@", 1)[0] == source_name]
    if failures:
        return "partial" if successes else "unavailable"
    return "available" if successes else None


def _source_status(scan: ScanResult, source_name: str, asset: Asset) -> str | None:
    """Return source outcome for one asset when the pipeline records it explicitly."""
    discovery = _discovery_source_status(scan, source_name)
    if discovery is not None:
        return discovery
    if source_name == "shodan_internetdb":
        stage = _stage(scan, "service_identification")
        if stage is None or asset.asset_type != AssetType.ip_address:
            return None
        ip = _ip_key(asset.value)
        if ip in {_ip_key(str(v)) for v in stage.details.get("ips_succeeded", [])}:
            return "available"
        if ip in {_ip_key(str(v)) for v in stage.details.get("ips_empty", [])}:
            return "empty"
        if ip in {_ip_key(str(v)) for v in stage.errors}:
            return "unavailable"
        return None
    network_names = {"rdap": "rdap", "ripestat": "bgp", "published_provider_ranges": "provider_ranges"}
    network_key = network_names.get(source_name)
    if network_key:
        stage = _stage(scan, "network_intelligence")
        if stage is None or asset.asset_type != AssetType.ip_address:
            return None
        ip = _ip_key(asset.value)
        details = stage.details
        if ip in {_ip_key(str(v)) for v in details.get("sources_succeeded", {}).get(network_key, [])}:
            return "available"
        if ip in {_ip_key(str(v)) for v in details.get("sources_empty", {}).get(network_key, [])}:
            return "empty"
        failed = stage.errors.get(network_key, {})
        if isinstance(failed, dict) and ip in {_ip_key(str(v)) for v in failed}:
            return "unavailable"
        return None
    return None


def _source_succeeded(status: str | None) -> bool:
    """Successful empty lookups are valid collection results for absence checks."""
    return status in {"available", "empty"}


def _observation_index(scan: ScanResult):
    by_id = {str(observation.observation_id): observation for observation in scan.observations}
    by_asset: dict[UUID, list] = {}
    for observation in scan.observations:
        by_asset.setdefault(observation.asset_id, []).append(observation)
    return by_id, by_asset


def _relationship_rows(scan: ScanResult):
    assets_by_id = {asset.asset_id: asset for asset in scan.assets}
    by_id, _ = _observation_index(scan)
    attribution = scan.attribution
    relationships = getattr(attribution, "relationships", []) if attribution else []
    rows = {}
    for relation in relationships:
        if relation.relationship_type != "RESOLVES_TO":
            continue
        source = assets_by_id.get(relation.source_asset_id)
        destination = assets_by_id.get(relation.target_asset_id)
        if source is None or destination is None:
            continue
        key = (asset_identity(source), asset_identity(destination))
        source_names = {by_id[str(evidence_id)].source.name for evidence_id in relation.evidence_ids
                        if str(evidence_id) in by_id}
        rows[key] = {"source_asset": source, "destination_asset": destination,
                     "source_names": source_names, "evidence_ids": [str(v) for v in relation.evidence_ids]}
    return rows


def _parent_relationship_rows(scan: ScanResult):
    assets_by_id = {asset.asset_id: asset for asset in scan.assets}
    rows = {}
    for child in scan.assets:
        parent = assets_by_id.get(child.parent_asset_id)
        if parent is None:
            continue
        key = (asset_identity(parent), asset_identity(child))
        rows[key] = {"parent": parent, "child": child,
                     "source_names": _asset_evidence_sources(scan, child)}
    return rows


def _asset_evidence_sources(scan: ScanResult, asset: Asset) -> set[str]:
    _, by_asset = _observation_index(scan)
    identifying_sources = {"crt_sh", "shodan", "amass"}
    names = {obs.source.name for obs in by_asset.get(asset.asset_id, [])
             if obs.source.name in identifying_sources}
    for row in _relationship_rows(scan).values():
        if row["destination_asset"].asset_id == asset.asset_id:
            names.update(row["source_names"] & identifying_sources)
    return names


def _add_event(events: list[ChangeEvent], seen: set[tuple], *, scan: ScanResult,
               detected_at: datetime, event_type: EventType, severity: Severity,
               asset: Asset, description: str, previous_value=None, current_value=None):
    marker = (event_type.value, asset_identity(asset), json.dumps(previous_value, sort_keys=True, default=str),
              json.dumps(current_value, sort_keys=True, default=str))
    if marker in seen:
        return
    seen.add(marker)
    events.append(ChangeEvent(
        scan_id=scan.scan_id, asset_id=asset.asset_id, event_type=event_type,
        severity=severity, description=description, previous_value=previous_value,
        current_value=current_value, detected_at=detected_at,
    ))


def _tech_data(observation) -> dict[str, Any]:
    data = observation.data
    cpe = data.get("cpe")
    product = data.get("product")
    if not product and isinstance(cpe, str):
        parts = cpe.split(":")
        if len(parts) == 13 and parts[:2] == ["cpe", "2.3"]:
            product = parts[4]
    return {"product": product, "version": data.get("version"), "cpe": cpe}


def _tech_key(asset: Asset, observation) -> tuple:
    data = _tech_data(observation)
    return (asset_identity(asset), str(data.get("product") or "").strip().casefold(),
            str(data.get("version") or "").strip().casefold(),
            str(data.get("cpe") or "").strip().casefold())


def _tech_rows(scan: ScanResult):
    assets = {asset.asset_id: asset for asset in scan.assets}
    rows = {}
    for observation in scan.observations:
        if observation.observation_type != "technology" or observation.asset_id not in assets:
            continue
        asset = assets[observation.asset_id]
        key = _tech_key(asset, observation)
        row = rows.setdefault(key, {"asset": asset, "data": _tech_data(observation), "sources": set()})
        row["sources"].add(observation.source.name)
    return rows


def _finding_key(finding: dict, assets_by_id: dict[UUID, Asset]):
    try:
        asset = assets_by_id.get(UUID(str(finding.get("asset_id"))))
    except (ValueError, TypeError):
        asset = None
    if asset is None:
        return None
    return (asset_identity(asset), str(finding.get("cve_id") or "").upper(),
            str(finding.get("product") or "").strip().casefold(),
            str(finding.get("observed_version") or "").strip().casefold(),
            str(finding.get("cpe") or "").strip().casefold())


def _priority_severity(priority: str | None) -> Severity:
    return {"critical": Severity.critical, "high": Severity.high,
            "medium": Severity.medium, "low": Severity.low}.get(str(priority or "").casefold(), Severity.info)


def _assessment(scan: ScanResult):
    return scan.vulnerability_assessment


def _assessment_findings(scan: ScanResult) -> list[dict]:
    assessment = _assessment(scan)
    return list(getattr(assessment, "findings", []) or []) if assessment else []


def _tech_matches_finding(finding: dict, tech_row: dict) -> bool:
    tech = tech_row["data"]
    requested = (str(finding.get("product") or "").strip().casefold(),
                 str(finding.get("observed_version") or "").strip().casefold(),
                 str(finding.get("cpe") or "").strip().casefold())
    observed = (str(tech.get("product") or "").strip().casefold(),
                str(tech.get("version") or "").strip().casefold(),
                str(tech.get("cpe") or "").strip().casefold())
    return all(not left or not right or left == right for left, right in zip(requested, observed)) and any(requested)


def _removal_assessment_issue(scan: ScanResult, asset: Asset, finding: dict) -> str | None:
    assessment = _assessment(scan)
    if assessment is None:
        return "current vulnerability assessment is missing"
    if scan.status != "completed" or assessment.status != "completed":
        return "current scan or vulnerability assessment is not complete"
    sources = assessment.sources or {}
    if any(sources.get(name, {}).get("status") != "available" for name in ("nvd", "epss", "kev")):
        return "one or more vulnerability intelligence sources are unavailable or partial"
    attribution_rows = getattr(scan.attribution, "results", []) if scan.attribution else []
    attribution = next((row for row in attribution_rows if row.asset_id == asset.asset_id), None)
    if attribution is None or attribution.vulnerability_assessment_eligibility != "eligible":
        return "asset is not eligible in the current attribution result"
    skipped = getattr(assessment, "skipped_assets", []) or []
    if any(str(row.get("asset_id")) == str(asset.asset_id) for row in skipped):
        return "asset was skipped by the current vulnerability assessment"
    current_tech = [row for row in _tech_rows(scan).values()
                    if asset_identity(row["asset"]) == asset_identity(asset) and _tech_matches_finding(finding, row)]
    if not current_tech:
        return "matching technology was not successfully observed in the current scan"
    for row in current_tech:
        if any(not _source_succeeded(_source_status(scan, name, asset)) for name in row["sources"]):
            return "technology collection source did not succeed for the current asset"
    return None


def compare_scans(previous: ScanResult | None, current: ScanResult, *,
                  compared_at: datetime | None = None) -> DeltaDetectionResult:
    """Compare scans of one target, preferring skipped comparisons over false removals."""
    compared_at = compared_at or datetime.now(timezone.utc)
    if compared_at.tzinfo is None:
        compared_at = compared_at.replace(tzinfo=timezone.utc)
    if previous is not None and (
        previous.target.target_id != current.target.target_id
        or previous.target.organization_id != current.target.organization_id
    ):
        raise ValueError("Cannot compare scans belonging to different targets or organizations")
    empty_summary = {"assets_in_current_scan": len(current.assets), "assets_present_in_both_scans": 0, "new_assets": 0,
                     "assets_no_longer_observed": 0, "attribute_changes": 0,
                     "new_vulnerability_associations": 0, "events": 0}
    if current.status in {"failed", "cancelled"} or (previous is not None and previous.status in {"failed", "cancelled"}):
        return DeltaDetectionResult(current.scan_id, previous.scan_id if previous else None, compared_at, "skipped",
                                    empty_summary, warnings=["A failed or cancelled scan cannot be compared reliably."])
    if previous is None:
        warnings = [] if current.status == "completed" else ["The baseline scan is partial; its inventory may be incomplete."]
        return DeltaDetectionResult(current.scan_id, None, compared_at,
                                    "baseline" if not warnings else "partial", empty_summary, warnings=warnings)

    events: list[ChangeEvent] = []
    warnings: list[str] = []
    warning_set: set[str] = set()
    seen_events: set[tuple] = set()

    def warn(message: str):
        if message not in warning_set:
            warning_set.add(message)
            warnings.append(message)

    for label, scan in (("previous", previous), ("current", current)):
        for stage_name, stage in scan.stages.items():
            if stage.status in {"partial", "failed"}:
                warn(f"The {label} scan's {stage_name} stage is {stage.status}; absence comparisons may be incomplete.")
        assessment = _assessment(scan)
        if assessment is not None:
            if assessment.status in {"partial", "failed"}:
                warn(f"The {label} vulnerability assessment is {assessment.status}.")
            for source_name, source in assessment.sources.items():
                if source.get("status") in {"partial", "unavailable"}:
                    warn(f"The {label} vulnerability source {source_name} is {source['status']}.")

    old_assets, new_assets = _asset_map(previous), _asset_map(current)
    for identity in sorted(new_assets.keys() - old_assets.keys()):
        asset = new_assets[identity]
        _add_event(events, seen_events, scan=current, detected_at=compared_at,
                   event_type=EventType.asset_newly_observed, severity=Severity.info,
                   asset=asset, description=f"New asset observed: {_identity_text(identity)}.",
                   current_value={"asset_type": identity[0], "value": identity[1]})

    for identity in sorted(old_assets.keys() - new_assets.keys()):
        asset = old_assets[identity]
        sources = _asset_evidence_sources(previous, asset)
        if not sources:
            warn(f"Skipped disappearance for {_identity_text(identity)}: previous source provenance is unavailable.")
            continue
        prior_ready = all(_source_succeeded(_source_status(previous, name, asset)) for name in sources)
        current_ready = all(_source_succeeded(_source_status(current, name, asset)) for name in sources)
        if previous.status != "completed" or current.status != "completed" or not prior_ready or not current_ready:
            warn(f"Skipped disappearance for {_identity_text(identity)}: scan or relevant source was incomplete, failed, or unavailable.")
            continue
        _add_event(events, seen_events, scan=current, detected_at=compared_at,
                   event_type=EventType.asset_no_longer_observed, severity=Severity.info,
                   asset=asset, description=f"Asset no longer observed: {_identity_text(identity)}.",
                   previous_value={"asset_type": identity[0], "value": identity[1]}, current_value=None)

    old_dns, new_dns = _relationship_rows(previous), _relationship_rows(current)
    for edge in sorted(new_dns.keys() - old_dns.keys(), key=str):
        row = new_dns[edge]
        if not row["source_names"] or any(not _source_succeeded(_source_status(current, name, row["source_asset"])) for name in row["source_names"]):
            warn(f"Skipped new DNS relationship {_identity_text(edge[0])} -> {_identity_text(edge[1])}: source outcome is unavailable.")
            continue
        source_asset, dest_asset = row["source_asset"], row["destination_asset"]
        _add_event(events, seen_events, scan=current, detected_at=compared_at,
                   event_type=EventType.asset_attribute_changed, severity=Severity.info,
                   asset=source_asset,
                   description=f"New DNS resolution observed: {source_asset.value} resolves to {dest_asset.value}.",
                   previous_value=None,
                   current_value={"relationship_type": "RESOLVES_TO", "resolves_to": dest_asset.value})

    for edge in sorted(old_dns.keys() - new_dns.keys(), key=str):
        row = old_dns[edge]
        source_asset = new_assets.get(edge[0])
        if source_asset is None:
            warn(f"Skipped DNS relationship removal for {_identity_text(edge[0])}: source asset is absent from the current scan.")
            continue
        names = row["source_names"]
        ready = bool(names) and all(
            _source_succeeded(_source_status(previous, name, row["source_asset"]))
            and _source_succeeded(_source_status(current, name, source_asset)) for name in names)
        if not ready:
            warn(f"Skipped DNS relationship removal for {_identity_text(edge[0])} -> {_identity_text(edge[1])}: relevant source did not succeed in both scans.")
            continue
        _add_event(events, seen_events, scan=current, detected_at=compared_at,
                   event_type=EventType.asset_attribute_changed, severity=Severity.info,
                   asset=source_asset,
                   description=f"DNS resolution no longer observed: {row['source_asset'].value} no longer resolves to {row['destination_asset'].value}.",
                   previous_value={"relationship_type": "RESOLVES_TO", "resolves_to": row["destination_asset"].value},
                   current_value=None)

    old_parents, new_parents = _parent_relationship_rows(previous), _parent_relationship_rows(current)
    for edge in sorted(new_parents.keys() - old_parents.keys(), key=str):
        if edge[1] not in old_assets:
            continue  # The new asset event already captures its initial parent link.
        row = new_parents[edge]
        child, parent = row["child"], row["parent"]
        _add_event(events, seen_events, scan=current, detected_at=compared_at,
                   event_type=EventType.asset_attribute_changed, severity=Severity.info,
                   asset=child, description=f"Parent relationship observed: {child.value} is linked under {parent.value}.",
                   previous_value=None,
                   current_value={"relationship_type": "PARENT_OF", "parent": parent.value})
    for edge in sorted(old_parents.keys() - new_parents.keys(), key=str):
        row = old_parents[edge]
        parent_id, child_id = edge
        child = new_assets.get(child_id)
        parent = new_assets.get(parent_id)
        if child is None or parent is None:
            continue  # Asset appearance/removal events cover this case.
        sources = row["source_names"]
        if (previous.status != "completed" or current.status != "completed" or not sources
                or any(not _source_succeeded(_source_status(previous, name, row["child"]))
                       or not _source_succeeded(_source_status(current, name, child)) for name in sources)):
            warn(f"Skipped parent relationship removal for {child.value}: relevant source did not succeed in both scans.")
            continue
        _add_event(events, seen_events, scan=current, detected_at=compared_at,
                   event_type=EventType.asset_attribute_changed, severity=Severity.info,
                   asset=child, description=f"Parent relationship no longer observed: {child.value} is no longer linked under {row['parent'].value}.",
                   previous_value={"relationship_type": "PARENT_OF", "parent": row["parent"].value},
                   current_value=None)

    old_tech, new_tech = _tech_rows(previous), _tech_rows(current)
    for key in sorted(new_tech.keys() - old_tech.keys(), key=str):
        row = new_tech[key]
        asset, data = row["asset"], row["data"]
        _add_event(events, seen_events, scan=current, detected_at=compared_at,
                   event_type=EventType.asset_attribute_changed, severity=Severity.info,
                   asset=asset, description=f"New technology observation for {asset.value}: {data.get('product') or data.get('cpe') or 'unknown product'} {data.get('version') or ''}".strip() + ".",
                   previous_value=None, current_value=data)
    for key in sorted(old_tech.keys() - new_tech.keys(), key=str):
        row = old_tech[key]
        identity, asset, data = key[0], row["asset"], row["data"]
        current_asset = new_assets.get(identity)
        ready = current_asset is not None and bool(row["sources"]) and previous.status == "completed" and current.status == "completed"
        if ready:
            ready = all(_source_succeeded(_source_status(previous, name, asset))
                        and _source_succeeded(_source_status(current, name, current_asset)) for name in row["sources"])
        if not ready:
            warn(f"Skipped technology disappearance for {_identity_text(identity)}: technology collection was incomplete or its source did not succeed in both scans.")
            continue
        _add_event(events, seen_events, scan=current, detected_at=compared_at,
                   event_type=EventType.asset_attribute_changed, severity=Severity.info,
                   asset=current_asset, description=f"Technology no longer observed for {current_asset.value}: {data.get('product') or data.get('cpe') or 'unknown product'} {data.get('version') or ''}".strip() + ".",
                   previous_value=data, current_value=None)

    current_asset_ids = {asset.asset_id: asset for asset in current.assets}
    old_findings = {_finding_key(row, {asset.asset_id: asset for asset in previous.assets}): row
                    for row in _assessment_findings(previous)}
    new_findings = {_finding_key(row, current_asset_ids): row for row in _assessment_findings(current)}
    old_findings.pop(None, None)
    new_findings.pop(None, None)
    for key in sorted(new_findings.keys() - old_findings.keys(), key=str):
        finding = new_findings[key]
        asset = current_asset_ids.get(UUID(str(finding["asset_id"])))
        if asset is None:
            continue
        _add_event(events, seen_events, scan=current, detected_at=compared_at,
                   event_type=EventType.new_vulnerability_association,
                   severity=_priority_severity(finding.get("risk_priority")), asset=asset,
                   description=f"New potential vulnerability association: {finding.get('cve_id')} on {asset.value} ({finding.get('product') or 'technology unknown'}).",
                   previous_value=None,
                   current_value={"cve_id": finding.get("cve_id"), "product": finding.get("product"),
                                  "observed_version": finding.get("observed_version"), "cpe": finding.get("cpe"),
                                  "risk_priority": finding.get("risk_priority"), "status": finding.get("status", "potential")})

    # ChangeEvent has no controlled type for a vulnerability association disappearing.
    for key in sorted(old_findings.keys() - new_findings.keys(), key=str):
        finding = old_findings[key]
        identity = key[0]
        current_asset = new_assets.get(identity)
        if current_asset is None:
            warn(f"No vulnerability removal event for {finding.get('cve_id')}: the asset is absent from the current scan.")
            continue
        issue = _removal_assessment_issue(current, current_asset, finding)
        if issue:
            warn(f"No vulnerability removal event for {finding.get('cve_id')} on {current_asset.value}: {issue}.")
        else:
            warn(f"No vulnerability removal event for {finding.get('cve_id')} on {current_asset.value}: ChangeEvent has no controlled vulnerability-removal type.")

    # The repository has no freshness threshold or per-source stale-data policy.
    # Source failures are retained as warnings above rather than called stale.
    counts = {
        "assets_in_current_scan": len(current.assets),
        "assets_present_in_both_scans": len(old_assets.keys() & new_assets.keys()),
        "new_assets": sum(e.event_type == EventType.asset_newly_observed for e in events),
        "assets_no_longer_observed": sum(e.event_type == EventType.asset_no_longer_observed for e in events),
        "attribute_changes": sum(e.event_type == EventType.asset_attribute_changed for e in events),
        "new_vulnerability_associations": sum(e.event_type == EventType.new_vulnerability_association for e in events),
        "events": len(events),
    }
    status = "partial" if warnings or previous.status != "completed" or current.status != "completed" else "completed"
    return DeltaDetectionResult(current.scan_id, previous.scan_id, compared_at, status, counts, events, warnings)


def save_delta_result(result: DeltaDetectionResult, output_dir: Path | str) -> Path:
    """Persist a delta artifact under the current scan directory."""
    scan_dir = Path(output_dir) / str(result.current_scan_id)
    scan_dir.mkdir(parents=True, exist_ok=True)
    output_path = scan_dir / "delta_detection.json"
    output_path.write_text(json.dumps(result.to_dict(), indent=2), encoding="utf-8")
    return output_path
