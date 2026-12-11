from datetime import datetime, timezone
from uuid import uuid4
import json

from app.analysis.attribution.service import attribute_assets
from app.discovery.service import DiscoveryResult
from app.enrichment.service_identification.service import ServiceIdentificationResult
from app.enrichment.network_intelligence.service import NetworkIntelligenceResult
from app.orchestration.scan_orchestrator import run_scan, save_scan_result
from app.schemas.asset import Asset
from app.schemas.common import Source
from app.schemas.observation import Observation
from app.schemas.target import Target

NOW = datetime(2026, 12, 10, tzinfo=timezone.utc)
ORG = uuid4()
TARGET = Target(organization_id=ORG, name="Example", authorized_domains=["example.test"])


def asset(value, kind="domain", parent=None, metadata=None):
    return Asset(organization_id=ORG, asset_type=kind, value=value, parent_asset_id=parent,
                 first_seen=NOW, last_seen=NOW, metadata=metadata or {})


def obs(a, kind, data, source="crt_sh"):
    return Observation(scan_id=uuid4(), asset_id=a.asset_id,
        source=Source(name=source, source_type="test"), observation_type=kind,
        data=data, confidence=.8, collected_at=NOW)


def test_relationships_and_association_follow_valid_parent_and_dns_edges():
    root = asset("example.test")
    sub = asset("api.example.test", "subdomain", root.asset_id)
    ip = asset("2001:db8::10", "ip_address")
    evidence = obs(sub, "dns_record", {"record_type": "AAAA", "resolves_to": "2001:0db8::10"})
    result = attribute_assets(TARGET, [root, sub, ip], [evidence], assessed_at=NOW)
    assert {(r.relationship_type, r.source_asset_id, r.target_asset_id) for r in result.relationships} == {
        ("PARENT_OF", root.asset_id, sub.asset_id), ("RESOLVES_TO", sub.asset_id, ip.asset_id)
    }
    assert next(r for r in result.relationships if r.relationship_type == "RESOLVES_TO").evidence_ids == [evidence.observation_id]
    assert all(item.target_association == "associated" for item in result.results)
    assert next(r for r in result.results if r.asset_id == ip.asset_id).vulnerability_assessment_eligibility == "review_required"


def test_boundary_validation_and_missing_references_are_safe():
    root = asset("example.test")
    lookalike = asset("notexample.test")
    orphan = asset("x.example.test", "subdomain", uuid4())
    invalid_dns = obs(root, "dns_record", {"record_type": "A", "resolves_to": "999.1.1.1"})
    result = attribute_assets(TARGET, [root, lookalike, orphan], [invalid_dns])
    by_id = {r.asset_id: r for r in result.results}
    assert by_id[root.asset_id].target_association == "associated"
    assert by_id[lookalike.asset_id].target_association == "not_established"
    assert by_id[orphan.asset_id].target_association == "not_established"
    assert len(result.relationships) == 0


def test_provider_exclusion_and_explicit_control_eligibility():
    ip = asset("203.0.113.5", "ip_address")
    provider = obs(ip, "provider_range_match", {"provider": "Cloudflare", "matched_range": "203.0.113.0/24"}, "published_provider_ranges")
    controlled = asset("api.example.test", "subdomain")
    result = attribute_assets(TARGET, [ip, controlled], [provider], organization_controlled_asset_ids={controlled.asset_id})
    ip_result, controlled_result = result.results
    assert (ip_result.infrastructure_attribution, ip_result.provider_category, ip_result.vulnerability_assessment_eligibility) == ("third_party", "cdn", "excluded")
    assert controlled_result.vulnerability_assessment_eligibility == "eligible"
    assert controlled_result.infrastructure_attribution == "organization_associated"


def test_trusted_control_is_eligible_without_target_association_or_asset_flags():
    controlled = asset("unrelated.example.net", "subdomain")
    result = attribute_assets(TARGET, [controlled], [], organization_controlled_asset_ids={controlled.asset_id})
    row = result.results[0]
    assert row.target_association == "not_established"
    assert row.infrastructure_attribution == "organization_associated"
    assert row.vulnerability_assessment_eligibility == "eligible"


def test_dns_association_does_not_establish_organization_control():
    root = asset("example.test")
    ip = asset("192.0.2.10", "ip_address")
    evidence = obs(root, "dns_record", {"record_type": "A", "resolves_to": ip.value})
    result = attribute_assets(TARGET, [root, ip], [evidence])
    ip_row = next(row for row in result.results if row.asset_id == ip.asset_id)
    assert ip_row.target_association == "associated"
    assert ip_row.infrastructure_attribution == "unknown"
    assert ip_row.vulnerability_assessment_eligibility == "review_required"


def test_rdap_bgp_evidence_alone_leaves_eligibility_for_review():
    ip = asset("203.0.113.6", "ip_address")
    evidence = [obs(ip, "rdap_registration", {"name": "Registry org"}, "rdap"), obs(ip, "bgp_routing", {"origin_asns": ["AS64496"]}, "ripestat")]
    result = attribute_assets(TARGET, [ip], evidence)
    assert result.results[0].infrastructure_attribution == "unknown"
    assert result.results[0].vulnerability_assessment_eligibility == "review_required"
    assert set(result.results[0].evidence_ids) == {o.observation_id for o in evidence}


def test_deduplicates_relationships_preserves_original_inputs_and_scan_outputs(tmp_path):
    root, ip = asset("example.test"), asset("192.0.2.2", "ip_address")
    evidence = obs(root, "dns_record", {"record_type": "A", "resolves_to": ip.value})
    duplicate = evidence.model_copy(update={"observation_id": uuid4()})
    before = evidence.model_dump(mode="json")
    result = attribute_assets(TARGET, [root, ip], [evidence, duplicate])
    relation = next(r for r in result.relationships if r.relationship_type == "RESOLVES_TO")
    assert len(result.relationships) == 1
    assert set(relation.evidence_ids) == {evidence.observation_id, duplicate.observation_id}
    assert evidence.model_dump(mode="json") == before
    scan_id = uuid4()
    scan_obs = evidence.model_copy(update={"scan_id": scan_id})
    scan = run_scan(TARGET, scan_id=scan_id,
        discovery_runner=lambda *args: DiscoveryResult([root, ip], [scan_obs], ["crt_sh"], {}),
        service_identifier=lambda *args: ServiceIdentificationResult(),
        network_intelligence=lambda *args: NetworkIntelligenceResult())
    save_scan_result(scan, tmp_path)
    directory = tmp_path / str(scan_id)
    assert directory.name == str(scan_id)
    assert {p.name for p in directory.iterdir()} == {"discovery.json", "enrichment.json", "relationships.json", "attribution.json", "vulnerability_assessment.json", "scan_summary.json"}
    assert json.loads((directory / "attribution.json").read_text())["scan_id"] == str(scan_id)
    second_id = uuid4()
    second = run_scan(TARGET, scan_id=second_id,
        discovery_runner=lambda *args: DiscoveryResult([], [], ["crt_sh"], {}),
        service_identifier=lambda *args: ServiceIdentificationResult(),
        network_intelligence=lambda *args: NetworkIntelligenceResult())
    save_scan_result(second, tmp_path)
    assert (tmp_path / str(scan_id) / "attribution.json").exists()
    assert (tmp_path / str(second_id) / "attribution.json").exists()
