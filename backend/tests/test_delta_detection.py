from copy import deepcopy
from datetime import datetime, timezone
import json
from uuid import uuid4

import pytest

from app.analysis.attribution.service import AttributionResult, AttributionRun, Relationship
from app.analysis.delta_detection.service import compare_scans, save_delta_result
from app.analysis.vulnerability_assessment.service import AssessmentResult
from app.orchestration.scan_orchestrator import ScanResult, StageResult
from app.schemas.asset import Asset
from app.schemas.change_event import ChangeEvent
from app.schemas.common import Source
from app.schemas.enums import EventType
from app.schemas.observation import Observation
from app.schemas.target import Target

NOW = datetime(2026, 12, 17, tzinfo=timezone.utc)
ORG = uuid4()
TARGET = Target(organization_id=ORG, name="Example", authorized_domains=["example.test"])


def asset(value, kind="domain", *, asset_id=None):
    return Asset(asset_id=asset_id or uuid4(), organization_id=ORG, asset_type=kind,
                 value=value, first_seen=NOW, last_seen=NOW)


def observation(asset_obj, kind, data, source="crt_sh", *, observation_id=None):
    return Observation(observation_id=observation_id or uuid4(), scan_id=uuid4(), asset_id=asset_obj.asset_id,
                       source=Source(name=source, source_type="test"), observation_type=kind,
                       data=data, collected_at=NOW)


def make_scan(*, assets=(), observations=(), discovery_success=("crt_sh@example.test",),
              discovery_errors=None, status="completed", relationships=(), service_details=None,
              service_errors=None, va=None, target=TARGET, scan_id=None):
    stages = {
        "discovery": StageResult("partial" if discovery_errors else "completed",
            {"sources_succeeded": list(discovery_success)}, discovery_errors or {}),
        "service_identification": StageResult("partial" if service_errors else "completed",
            service_details or {"ips_succeeded": [], "ips_empty": []}, service_errors or {}),
        "network_intelligence": StageResult("completed", {"sources_succeeded": {}, "sources_empty": {}}),
    }
    attribution = AttributionRun(results=[], relationships=list(relationships))
    return ScanResult(scan_id=scan_id or uuid4(), target=target, status=status, assets=list(assets),
        observations=list(observations), stages=stages, failures={}, statistics={},
        started_at=NOW, completed_at=NOW, attribution=attribution, vulnerability_assessment=va)


def test_new_subdomain_and_ip_are_detected():
    root = asset("example.test")
    previous = make_scan(assets=[root])
    subdomain, ip = asset("api.example.test", "subdomain"), asset("192.0.2.20", "ip_address")
    current = make_scan(assets=[root, subdomain, ip])
    result = compare_scans(previous, current, compared_at=NOW)
    new = [event for event in result.events if event.event_type == EventType.asset_newly_observed]
    assert {event.asset_id for event in new} == {subdomain.asset_id, ip.asset_id}
    assert result.summary["new_assets"] == 2


def test_asset_disappearance_requires_successful_relevant_source_in_both_scans():
    domain = asset("api.example.test", "subdomain")
    evidence = observation(domain, "certificate_name", {"crtsh_id": 4})
    previous = make_scan(assets=[domain], observations=[evidence])
    current = make_scan(discovery_success=("crt_sh@example.test",))
    result = compare_scans(previous, current)
    event = next(event for event in result.events if event.event_type == EventType.asset_no_longer_observed)
    assert event.asset_id == domain.asset_id
    assert event.previous_value == {"asset_type": "subdomain", "value": "api.example.test"}

    failed_current = make_scan(discovery_success=(), discovery_errors={"crt_sh@example.test": "timeout"})
    guarded = compare_scans(previous, failed_current)
    assert not any(event.event_type == EventType.asset_no_longer_observed for event in guarded.events)
    assert guarded.warnings


def test_same_asset_identity_with_different_generated_ids_is_not_new_or_removed():
    old = asset("API.Example.Test.", "subdomain")
    new = asset("api.example.test", "subdomain")
    result = compare_scans(make_scan(assets=[old]), make_scan(assets=[new]))
    assert not any(event.event_type in {EventType.asset_newly_observed, EventType.asset_no_longer_observed}
                   for event in result.events)


def test_identical_scans_have_no_asset_events():
    host = asset("api.example.test", "subdomain")
    evidence = observation(host, "certificate_name", {"crtsh_id": 1})
    scan = make_scan(assets=[host], observations=[evidence])
    result = compare_scans(scan, scan)
    assert result.events == []
    assert result.status == "completed"


def test_dns_addition_and_source_confirmed_removal():
    domain, old_ip, new_ip = asset("api.example.test", "subdomain"), asset("192.0.2.1", "ip_address"), asset("192.0.2.2", "ip_address")
    old_obs = observation(domain, "dns_record", {"record_type": "A", "resolves_to": old_ip.value}, "shodan")
    new_obs = observation(domain, "dns_record", {"record_type": "A", "resolves_to": new_ip.value}, "shodan")
    old_rel = Relationship(source_asset_id=domain.asset_id, relationship_type="RESOLVES_TO",
                           target_asset_id=old_ip.asset_id, evidence_ids=[old_obs.observation_id])
    new_rel = Relationship(source_asset_id=domain.asset_id, relationship_type="RESOLVES_TO",
                           target_asset_id=new_ip.asset_id, evidence_ids=[new_obs.observation_id])
    previous = make_scan(assets=[domain, old_ip], observations=[old_obs], relationships=[old_rel],
                         discovery_success=("shodan@example.test",))
    current = make_scan(assets=[domain, new_ip], observations=[new_obs], relationships=[new_rel],
                        discovery_success=("shodan@example.test",))
    result = compare_scans(previous, current)
    changes = [event for event in result.events if event.event_type == EventType.asset_attribute_changed]
    assert len(changes) == 2
    assert any("New DNS resolution" in event.description for event in changes)
    assert any("no longer resolves" in event.description for event in changes)
    assert all(isinstance(event, ChangeEvent) for event in result.events)


def test_dns_removal_is_not_reported_if_source_failed():
    domain, ip = asset("api.example.test", "subdomain"), asset("192.0.2.1", "ip_address")
    evidence = observation(domain, "dns_record", {"record_type": "A", "resolves_to": ip.value}, "shodan")
    relation = Relationship(source_asset_id=domain.asset_id, relationship_type="RESOLVES_TO",
                            target_asset_id=ip.asset_id, evidence_ids=[evidence.observation_id])
    previous = make_scan(assets=[domain, ip], observations=[evidence], relationships=[relation],
                         discovery_success=("shodan@example.test",))
    current = make_scan(assets=[domain], discovery_success=(), discovery_errors={"shodan@example.test": "offline"})
    result = compare_scans(previous, current)
    assert not any("no longer resolves" in event.description for event in result.events)


def test_changed_parent_relationship_is_reported_for_existing_asset():
    old_parent, new_parent = asset("example.test"), asset("services.example.test", "subdomain")
    child = asset("api.example.test", "subdomain")
    old_child = child.model_copy(update={"parent_asset_id": old_parent.asset_id})
    new_child = child.model_copy(update={"parent_asset_id": new_parent.asset_id})
    old_evidence = observation(old_child, "certificate_name", {"crtsh_id": 21})
    new_evidence = observation(new_child, "certificate_name", {"crtsh_id": 22})
    previous = make_scan(assets=[old_parent, new_parent, old_child], observations=[old_evidence])
    current = make_scan(assets=[old_parent, new_parent, new_child], observations=[new_evidence])
    result = compare_scans(previous, current)
    parent_events = [event for event in result.events if event.event_type == EventType.asset_attribute_changed
                     and "Parent relationship" in event.description]
    assert len(parent_events) == 2


def test_new_technology_and_no_removal_if_collection_failed():
    host = asset("192.0.2.30", "ip_address")
    tech = observation(host, "technology", {"product": "nginx", "version": "1.25"}, "shodan_internetdb")
    previous = make_scan(assets=[host])
    current = make_scan(assets=[host], observations=[tech],
                        service_details={"ips_succeeded": [host.value], "ips_empty": []})
    added = compare_scans(previous, current)
    assert any(event.event_type == EventType.asset_attribute_changed and "New technology" in event.description for event in added.events)

    prior = make_scan(assets=[host], observations=[tech],
                      service_details={"ips_succeeded": [host.value], "ips_empty": []})
    failed = make_scan(assets=[host], service_errors={host.value: "timeout"})
    removed = compare_scans(prior, failed)
    assert not any(event.event_type == EventType.asset_attribute_changed and "no longer observed" in event.description for event in removed.events)
    assert removed.warnings

    empty = make_scan(assets=[host], service_details={"ips_succeeded": [], "ips_empty": [host.value]})
    empty_result = compare_scans(prior, empty)
    assert any(event.event_type == EventType.asset_attribute_changed and "Technology no longer observed" in event.description
               for event in empty_result.events)


def _finding(asset_obj, finding_id, **updates):
    row = {"finding_id": str(finding_id), "asset_id": str(asset_obj.asset_id), "cve_id": "CVE-2024-1234",
           "product": "nginx", "observed_version": "1.25", "cpe": None,
           "risk_priority": "High", "status": "potential",
           "source_availability": {"nvd": "available", "epss": "available", "kev": "available"}}
    return {**row, **updates}


def _eligible_attribution(asset_obj):
    return AttributionRun(results=[AttributionResult(asset_id=asset_obj.asset_id,
        target_association="not_established", infrastructure_attribution="organization_associated",
        vulnerability_assessment_eligibility="eligible", reasoning="explicit trust", assessed_at=NOW)], relationships=[])


def _va(asset_obj, findings, *, status="completed", sources=None, skipped=()):
    return AssessmentResult(scan_id=uuid4(), status=status, findings=findings,
        sources=sources or {name: {"status": "available"} for name in ("nvd", "epss", "kev")},
        skipped_assets=list(skipped))


def test_new_vulnerability_association_and_finding_id_independent_identity():
    host = asset("192.0.2.40", "ip_address")
    tech = observation(host, "technology", {"product": "nginx", "version": "1.25"}, "shodan_internetdb")
    attribution = _eligible_attribution(host)
    tech_stage = {"ips_succeeded": [host.value], "ips_empty": []}
    old = make_scan(assets=[host], observations=[tech], va=_va(host, []), service_details=tech_stage)
    current = make_scan(assets=[host], observations=[tech], va=_va(host, [_finding(host, uuid4())]),
                        service_details=tech_stage)
    current.attribution = attribution
    result = compare_scans(old, current)
    events = [event for event in result.events if event.event_type == EventType.new_vulnerability_association]
    assert len(events) == 1
    assert events[0].severity.value == "high"

    duplicate_prev = make_scan(assets=[host], observations=[tech], va=_va(host, [_finding(host, uuid4())]), service_details=tech_stage)
    duplicate_now = make_scan(assets=[host], observations=[tech], va=_va(host, [_finding(host, uuid4())]), service_details=tech_stage)
    assert not any(event.event_type == EventType.new_vulnerability_association
                   for event in compare_scans(duplicate_prev, duplicate_now).events)

    regenerated_host = asset(host.value, host.asset_type)
    regenerated_tech = observation(regenerated_host, "technology", {"product": "nginx", "version": "1.25"}, "shodan_internetdb")
    regenerated = make_scan(assets=[regenerated_host], observations=[regenerated_tech],
        va=_va(regenerated_host, [_finding(regenerated_host, uuid4())]), service_details=tech_stage)
    regenerated.attribution = _eligible_attribution(regenerated_host)
    stable_result = compare_scans(duplicate_prev, regenerated)
    assert not any(event.event_type == EventType.new_vulnerability_association for event in stable_result.events)


@pytest.mark.parametrize("va_status,sources,is_skipped", [
    ("partial", None, False),
    ("completed", {"nvd": {"status": "unavailable"}, "epss": {"status": "available"}, "kev": {"status": "available"}}, False),
    ("completed", {"nvd": {"status": "available"}, "epss": {"status": "unavailable"}, "kev": {"status": "available"}}, False),
    ("completed", {"nvd": {"status": "available"}, "epss": {"status": "available"}, "kev": {"status": "unavailable"}}, False),
    ("completed", None, True),
])
def test_vulnerability_disappearance_is_never_mislabeled_as_resolution(va_status, sources, is_skipped):
    host = asset("192.0.2.50", "ip_address")
    tech = observation(host, "technology", {"product": "nginx", "version": "1.25"}, "shodan_internetdb")
    finding = _finding(host, uuid4())
    prior_va = _va(host, [finding])
    previous = make_scan(assets=[host], observations=[tech], va=prior_va,
                         service_details={"ips_succeeded": [host.value], "ips_empty": []})
    current_va = _va(host, [], status=va_status, sources=sources,
                     skipped=({"asset_id": str(host.asset_id)},) if is_skipped else ())
    current = make_scan(assets=[host], observations=[tech], va=current_va,
                        service_details={"ips_succeeded": [host.value], "ips_empty": []})
    current.attribution = _eligible_attribution(host)
    result = compare_scans(previous, current)
    assert not any(event.event_type == EventType.asset_no_longer_observed for event in result.events)
    assert not any("resolved" in event.description.casefold() for event in result.events)
    assert result.warnings


def test_different_targets_rejected_and_missing_previous_is_baseline():
    current = make_scan()
    other = Target(organization_id=ORG, name="Other", authorized_domains=["other.test"])
    with pytest.raises(ValueError, match="different targets"):
        compare_scans(make_scan(target=other), current)
    baseline = compare_scans(None, current)
    assert baseline.status == "baseline" and baseline.events == []


def test_inputs_are_not_mutated_and_output_serializes_schema_events(tmp_path):
    old_asset, new_asset = asset("old.example.test", "subdomain"), asset("new.example.test", "subdomain")
    previous, current = make_scan(assets=[old_asset]), make_scan(assets=[new_asset])
    before = deepcopy((previous.assets, current.assets, previous.observations, current.observations))
    result = compare_scans(previous, current)
    assert (previous.assets, current.assets, previous.observations, current.observations) == before
    path = save_delta_result(result, tmp_path / "output")
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert path.name == "delta_detection.json"
    assert payload["current_scan_id"] == str(current.scan_id)
    assert all(ChangeEvent.model_validate(event) for event in payload["events"])


def test_failed_scans_are_skipped_without_events():
    previous = make_scan(status="failed")
    current = make_scan()
    result = compare_scans(previous, current)
    assert result.status == "skipped" and result.events == []


def test_partial_current_scan_does_not_claim_asset_disappearance():
    host = asset("api.example.test", "subdomain")
    evidence = observation(host, "certificate_name", {"crtsh_id": 9})
    previous = make_scan(assets=[host], observations=[evidence])
    current = make_scan(discovery_success=("crt_sh@example.test",), status="partial")
    result = compare_scans(previous, current)
    assert not any(event.event_type == EventType.asset_no_longer_observed for event in result.events)
    assert result.status == "partial" and result.warnings


def test_duplicate_technology_observations_do_not_duplicate_events():
    host = asset("192.0.2.60", "ip_address")
    one = observation(host, "technology", {"product": "nginx", "version": "1.25"}, "shodan_internetdb")
    duplicate = observation(host, "technology", {"product": "nginx", "version": "1.25"}, "shodan_internetdb")
    current = make_scan(assets=[host], observations=[one, duplicate],
                        service_details={"ips_succeeded": [host.value], "ips_empty": []})
    result = compare_scans(make_scan(assets=[host]), current)
    tech_events = [event for event in result.events if event.event_type == EventType.asset_attribute_changed]
    assert len(tech_events) == 1
