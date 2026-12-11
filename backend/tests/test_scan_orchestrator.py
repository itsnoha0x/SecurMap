import json
from datetime import datetime, timezone, timedelta
from uuid import uuid4

import pytest

from app.discovery.service import DiscoveryResult
from app.enrichment.service_identification.service import ServiceIdentificationResult
from app.enrichment.network_intelligence.service import NetworkIntelligenceResult
from app.orchestration.scan_orchestrator import run_scan, save_scan_result
from app.schemas.asset import Asset
from app.schemas.common import Source
from app.schemas.observation import Observation
from app.schemas.target import Target

NOW = datetime(2026, 12, 9, tzinfo=timezone.utc)


def make_asset(value, asset_type="ip_address"):
    return Asset(
        organization_id=ORG,
        asset_type=asset_type,
        value=value,
        first_seen=NOW,
        last_seen=NOW,
    )


def make_observation(asset, scan_id, source_name, kind, data):
    return Observation(
        scan_id=scan_id,
        asset_id=asset.asset_id,
        source=Source(name=source_name, source_type="test_source"),
        observation_type=kind,
        data=data,
        confidence=0.8,
        collected_at=NOW,
    )


ORG = uuid4()
TARGET = Target(
    organization_id=ORG,
    name="Example",
    authorized_domains=["example.test"],
)


def no_network_intelligence(*args, **kwargs):
    return NetworkIntelligenceResult()


def test_successful_scan_runs_stages_in_order_and_merges_results():
    scan_id = uuid4()
    ip_asset = make_asset("203.0.113.5")
    domain_asset = make_asset("example.test", "domain")
    discovery_obs = make_observation(ip_asset, scan_id, "crt_sh", "certificate_name", {"name": "api.example.test"})
    service_obs = make_observation(ip_asset, scan_id, "shodan_internetdb", "reported_ports", {"ports": [443]})
    network_obs = make_observation(ip_asset, scan_id, "ripestat", "bgp_routing", {"origin_asns": ["AS64496"]})
    calls = []

    def discovery(target, sources, received_scan_id):
        calls.append("discovery")
        assert target is TARGET
        assert sources == ["crt_sh"]
        assert received_scan_id == scan_id
        return DiscoveryResult([ip_asset, domain_asset], [discovery_obs], ["crt_sh@example.test"], {})

    def identify(assets, received_scan_id):
        calls.append("service_identification")
        assert assets == [ip_asset]
        assert received_scan_id == scan_id
        return ServiceIdentificationResult(
            observations=[service_obs], ips_succeeded=[ip_asset.value]
        )

    def network(assets, received_scan_id):
        calls.append("network_intelligence")
        assert assets == [ip_asset]
        assert received_scan_id == scan_id
        return NetworkIntelligenceResult(
            observations=[network_obs], sources_succeeded={"bgp": [ip_asset.value]}
        )

    result = run_scan(
        TARGET,
        ["crt_sh"],
        scan_id=scan_id,
        discovery_runner=discovery,
        service_identifier=identify,
        network_intelligence=network,
    )

    assert calls == ["discovery", "service_identification", "network_intelligence"]
    assert result.status == "completed"
    assert result.assets == [ip_asset, domain_asset]
    assert {observation.observation_id for observation in result.observations} == {
        discovery_obs.observation_id, service_obs.observation_id, network_obs.observation_id
    }
    assert all(observation.scan_id == scan_id for observation in result.observations)
    assert all(observation.asset_id == ip_asset.asset_id for observation in result.observations)
    assert result.statistics["observations"] == 3


def test_duplicate_observations_from_stages_are_removed():
    scan_id = uuid4()
    asset = make_asset("203.0.113.6")
    original = make_observation(asset, scan_id, "source", "evidence", {"value": "same"})
    duplicate = original.model_copy(update={
        "observation_id": uuid4(),
        "collected_at": NOW + timedelta(seconds=1),
    })
    result = run_scan(
        TARGET,
        scan_id=scan_id,
        discovery_runner=lambda *args: DiscoveryResult([asset], [original], ["source"], {}),
        service_identifier=lambda *args: ServiceIdentificationResult(
            observations=[duplicate, duplicate], ips_succeeded=[asset.value]
        ),
        network_intelligence=no_network_intelligence,
    )
    assert len(result.observations) == 1


def test_partial_discovery_failure_is_preserved_and_later_stages_continue():
    asset = make_asset("203.0.113.7")
    service_obs = make_observation(asset, uuid4(), "shodan_internetdb", "reported_ports", {"ports": [80]})
    result = run_scan(
        TARGET,
        discovery_runner=lambda *args: DiscoveryResult(
            [asset], [], ["crt_sh@example.test"], {"amass@example.test": "unavailable"}
        ),
        service_identifier=lambda assets, scan_id: ServiceIdentificationResult(
            observations=[service_obs.model_copy(update={"scan_id": scan_id})],
            ips_succeeded=[asset.value],
        ),
        network_intelligence=no_network_intelligence,
    )
    assert result.status == "partial"
    assert result.stages["discovery"].status == "partial"
    assert result.failures["discovery_sources"] == {"amass@example.test": "unavailable"}
    assert result.observations[0].observation_type == "reported_ports"


def test_partial_service_identification_preserves_successful_ip_results():
    scan_id = uuid4()
    good, bad = make_asset("203.0.113.9"), make_asset("203.0.113.10")
    discovery_obs = make_observation(good, scan_id, "crt_sh", "found", {})
    service_obs = make_observation(good, scan_id, "shodan_internetdb", "reported_ports", {"ports": [443]})
    result = run_scan(
        TARGET,
        scan_id=scan_id,
        discovery_runner=lambda *args: DiscoveryResult([good, bad], [discovery_obs], ["crt_sh"], {}),
        service_identifier=lambda assets, passed_scan_id: ServiceIdentificationResult(
            observations=[service_obs],
            ips_succeeded=[good.value],
            ips_failed={bad.value: "timeout"},
        ),
        network_intelligence=no_network_intelligence,
    )
    assert result.status == "partial"
    assert result.stages["service_identification"].status == "partial"
    assert result.failures["service_identification"] == {bad.value: "timeout"}
    assert {o.observation_id for o in result.observations} == {
        discovery_obs.observation_id, service_obs.observation_id
    }


def test_network_intelligence_partial_failure_is_visible_and_preserves_prior_results():
    scan_id = uuid4()
    asset = make_asset("203.0.113.12")
    discovery_obs = make_observation(asset, scan_id, "crt_sh", "found", {})
    service_obs = make_observation(asset, scan_id, "shodan_internetdb", "reported_ports", {"ports": [443]})
    network_obs = make_observation(asset, scan_id, "rdap", "rdap_registration", {"name": "Example network"})
    result = run_scan(
        TARGET,
        scan_id=scan_id,
        discovery_runner=lambda *args: DiscoveryResult([asset], [discovery_obs], ["crt_sh"], {}),
        service_identifier=lambda *args: ServiceIdentificationResult(
            observations=[service_obs], ips_succeeded=[asset.value]
        ),
        network_intelligence=lambda *args: NetworkIntelligenceResult(
            observations=[network_obs],
            sources_succeeded={"rdap": [asset.value]},
            sources_failed={"bgp": {asset.value: "timeout"}},
        ),
    )
    assert result.status == "partial"
    assert result.stages["network_intelligence"].status == "partial"
    assert result.failures["network_intelligence"] == {"bgp": {asset.value: "timeout"}}
    assert {o.observation_id for o in result.observations} == {
        discovery_obs.observation_id, service_obs.observation_id, network_obs.observation_id
    }


def test_empty_discovery_skips_enrichment_and_completes():
    result = run_scan(
        TARGET,
        discovery_runner=lambda *args: DiscoveryResult([], [], ["crt_sh"], {}),
        service_identifier=lambda *args: pytest.fail("service enrichment should be skipped"),
        network_intelligence=no_network_intelligence,
    )
    assert result.status == "completed"
    assert result.stages["service_identification"].status == "skipped"
    assert result.assets == []
    assert result.observations == []


def test_fully_failed_discovery_produces_failed_scan():
    result = run_scan(
        TARGET,
        discovery_runner=lambda *args: DiscoveryResult([], [], [], {"crt_sh": "offline"}),
        network_intelligence=no_network_intelligence,
    )
    assert result.status == "failed"


def test_scan_result_serializes_to_json_file(tmp_path):
    scan_id = uuid4()
    asset = make_asset("203.0.113.11")
    observation = make_observation(asset, scan_id, "source", "evidence", {"x": 1})
    result = run_scan(
        TARGET,
        scan_id=scan_id,
        discovery_runner=lambda *args: DiscoveryResult([asset], [observation], ["source"], {}),
        service_identifier=lambda *args: ServiceIdentificationResult(ips_empty=[asset.value]),
        network_intelligence=no_network_intelligence,
    )
    output_path = save_scan_result(result, tmp_path / "results")
    payload = json.loads(output_path.read_text(encoding="utf-8"))
    assert output_path.name == f"scan_{scan_id}.json"
    assert payload["scan_id"] == str(scan_id)
    assert payload["target"]["authorized_domains"] == ["example.test"]
    assert payload["status"] == "completed"
    assert payload["observations"][0]["scan_id"] == str(scan_id)
    assert payload["assets"][0]["asset_id"] == str(asset.asset_id)
