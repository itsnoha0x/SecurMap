from datetime import datetime, timezone
from ipaddress import ip_address
from uuid import uuid4

import httpx
import pytest

from app.enrichment.network_intelligence import clients
from app.enrichment.network_intelligence.clients import (
    IntelligenceError,
    fetch_bgp,
    fetch_provider_matches,
    fetch_rdap,
)
from app.enrichment.network_intelligence.service import (
    NetworkIntelligenceResult,
    enrich_network_intelligence,
)
from app.schemas.asset import Asset

NOW = datetime(2026, 12, 10, tzinfo=timezone.utc)


def make_asset(value="203.0.113.10", asset_type="ip_address"):
    return Asset(
        organization_id=uuid4(), asset_type=asset_type, value=value,
        first_seen=NOW, last_seen=NOW,
    )


def test_rdap_bootstrap_selects_registry_and_normalizes_registration_fields():
    clients.clear_caches()
    calls = []

    def handler(request):
        calls.append(str(request.url))
        if request.url.path.endswith("ipv4.json"):
            return httpx.Response(200, json={"version": "1", "publication": "2026-01-01", "services": [[ ["203.0.113.0/24"], ["https://rdap.example.test/"] ]]})
        return httpx.Response(200, json={
            "name": "Example Net", "handle": "NET-203-0-113", "cidr0_cidrs": [{"v4": "203.0.113.0", "length": 24}],
            "entities": [{"vcardArray": ["vcard", [["fn", {}, "text", "Example Registry Org"]]]}],
            "links": [{"rel": "self", "href": "https://rdap.example.test/ip/203.0.113.10"}],
        })

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        record = fetch_rdap("203.0.113.10", client)
        again = fetch_rdap("203.0.113.11", client)
    assert record["name"] == "Example Net"
    assert len(calls) == 3  # one cached bootstrap, two distinct IP registration lookups
    assert again["cidr0_cidrs"][0]["length"] == 24


@pytest.mark.parametrize("response", [
    httpx.Response(200, json=[]),
    httpx.Response(200, text="not json"),
    httpx.Response(503),
])
def test_rdap_malformed_and_failed_lookups_raise(response, monkeypatch):
    clients.clear_caches()
    monkeypatch.setattr(clients.time, "sleep", lambda _: None)
    with httpx.Client(transport=httpx.MockTransport(lambda request: response)) as client:
        with pytest.raises(IntelligenceError):
            fetch_rdap("203.0.113.10", client)


def test_rdap_missing_registration_fields_produces_no_observation():
    record = {"objectClassName": "ip network"}
    result = enrich_network_intelligence(
        [make_asset()], uuid4(),
        fetchers={"rdap": lambda ip: record, "bgp": lambda ip: None, "provider_ranges": lambda ip: []},
        collected_at=NOW,
    )
    assert not result.observations
    assert result.sources_empty["rdap"] == ["203.0.113.10"]


def test_bgp_lookup_returns_prefix_asn_and_separate_organisation():
    requests = []

    def handler(request):
        requests.append(request.url.path)
        if request.url.path.endswith("network-info/data.json"):
            return httpx.Response(200, json={"data": {"prefix": "203.0.113.0/24", "asns": [64496]}})
        return httpx.Response(200, json={"data": {"holder": "Example Transit"}})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        record = fetch_bgp("203.0.113.10", client)
    assert record == {"prefix": "203.0.113.0/24", "asns": [64496], "asn_organisations": {"64496": "Example Transit"}}
    assert len(requests) == 2


@pytest.mark.parametrize("asn", [64496, "64496", "AS64496"])
def test_bgp_accepts_documented_numeric_and_string_asn_encodings(asn):
    def handler(request):
        if request.url.path.endswith("network-info/data.json"):
            return httpx.Response(200, json={"data": {"prefix": "203.0.113.0/24", "asns": [asn]}})
        return httpx.Response(200, json={"data": {"holder": "Example Transit"}})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        record = fetch_bgp("203.0.113.10", client)
    assert record["asns"] == [64496]


def test_bgp_no_route_and_missing_asn_information_are_empty_or_partial_data():
    with httpx.Client(transport=httpx.MockTransport(lambda request: httpx.Response(200, json={"data": {"prefix": None, "asns": []}}))) as client:
        assert fetch_bgp("203.0.113.10", client) == {"prefix": None, "asns": [], "asn_organisations": {}}
    result = enrich_network_intelligence(
        [make_asset()], uuid4(),
        fetchers={"rdap": lambda ip: None, "bgp": lambda ip: {"prefix": None, "asns": []}, "provider_ranges": lambda ip: []},
        collected_at=NOW,
    )
    assert result.sources_empty["bgp"] == ["203.0.113.10"]


def test_bgp_api_failure_raises(monkeypatch):
    monkeypatch.setattr(clients.time, "sleep", lambda _: None)
    with httpx.Client(transport=httpx.MockTransport(lambda request: httpx.Response(403))) as client:
        with pytest.raises(IntelligenceError, match="403"):
            fetch_bgp("203.0.113.10", client)


def test_provider_ipv4_ipv6_matching_and_cache_reuse(monkeypatch):
    clients.clear_caches()
    calls = []

    def handler(request):
        calls.append(str(request.url))
        if "ips-v4" in request.url.path:
            return httpx.Response(200, text="203.0.113.0/24\n")
        if "ips-v6" in request.url.path:
            return httpx.Response(200, text="2001:db8::/32\n")
        return httpx.Response(200, json={"addresses": ["198.51.100.0/24"], "ipv6_addresses": ["2001:db8:1::/48"]})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        v4 = fetch_provider_matches("203.0.113.4", client)
        v6 = fetch_provider_matches("2001:db8::5", client)
        no_match = fetch_provider_matches("192.0.2.8", client)
    assert [row["provider"] for row in v4["matches"]] == ["cloudflare"]
    assert [row["provider"] for row in v6["matches"]] == ["cloudflare"]
    assert v4["matches"][0]["ranges_retrieved_at"]
    assert no_match["matches"] == []
    assert len(calls) == 3


def test_provider_source_failure_is_reported(monkeypatch):
    clients.clear_caches()
    with httpx.Client(transport=httpx.MockTransport(lambda request: httpx.Response(503))) as client:
        with pytest.raises(IntelligenceError, match="unavailable"):
            fetch_provider_matches("203.0.113.10", client)


def test_partial_provider_outage_keeps_matches_and_reports_missing_source():
    result = enrich_network_intelligence(
        [make_asset()], uuid4(),
        fetchers={
            "rdap": lambda ip: None,
            "bgp": lambda ip: None,
            "provider_ranges": lambda ip: {
                "matches": [{"provider": "cloudflare", "range": "203.0.113.0/24", "source_url": "https://ranges.test"}],
                "errors": ["Fastly endpoint unavailable"],
            },
        },
        collected_at=NOW,
    )
    assert result.status == "partial"
    assert len(result.observations) == 1
    assert result.sources_failed["provider_ranges"]["203.0.113.10"] == "Fastly endpoint unavailable"


def test_service_processes_only_existing_ips_and_isolates_source_and_ip_failures():
    ip_asset, ip_asset2 = make_asset(), make_asset("2001:db8::1")
    domain = make_asset("example.test", "domain")
    scan_id = uuid4()
    before = [item.model_dump(mode="json") for item in (ip_asset, ip_asset2, domain)]

    def rdap(ip):
        if ip == ip_asset2.value:
            raise TimeoutError("RDAP timeout")
        return {"name": "Registration Network", "cidr0_cidrs": [{"v4": "203.0.113.0", "length": 24}]}

    result = enrich_network_intelligence(
        [ip_asset, domain, ip_asset2], scan_id,
        fetchers={
            "rdap": rdap,
            "bgp": lambda ip: {"prefix": "203.0.113.0/24", "asns": [64496], "asn_organisations": {"64496": "Transit"}} if ip == ip_asset.value else None,
            "provider_ranges": lambda ip: [{"provider": "cloudflare", "range": "203.0.113.0/24", "source_url": "https://ranges.test"}] if ip == ip_asset.value else [],
        },
        collected_at=NOW,
    )
    assert result.status == "partial"
    assert result.sources_failed["rdap"] == {ip_asset2.value: "TimeoutError: RDAP timeout"}
    assert {observation.observation_type for observation in result.observations} == {
        "rdap_registration", "bgp_routing", "provider_range_match"
    }
    assert all(observation.asset_id == ip_asset.asset_id for observation in result.observations)
    assert all(observation.scan_id == scan_id for observation in result.observations)
    bgp = next(o for o in result.observations if o.observation_type == "bgp_routing")
    assert bgp.data["origin_asns"] == ["AS64496"]
    assert bgp.data["asn_organisations"] == {"AS64496": "Transit"}
    assert ip_address("203.0.113.10")
    assert [item.model_dump(mode="json") for item in (ip_asset, ip_asset2, domain)] == before


def test_only_ip_assets_are_queried_and_source_failure_does_not_block_others():
    domain, asset = make_asset("example.test", "domain"), make_asset()
    calls = {"rdap": [], "bgp": [], "provider_ranges": []}

    def broken(ip):
        calls["rdap"].append(ip)
        raise RuntimeError("offline")

    def bgp(ip):
        calls["bgp"].append(ip)
        return {"prefix": "203.0.113.0/24", "asns": []}

    def provider(ip):
        calls["provider_ranges"].append(ip)
        return []

    result = enrich_network_intelligence(
        [domain, asset], uuid4(),
        fetchers={"rdap": broken, "bgp": bgp, "provider_ranges": provider},
    )
    assert calls == {key: [asset.value] for key in calls}
    assert result.sources_failed["rdap"][asset.value] == "RuntimeError: offline"
    assert result.sources_empty["provider_ranges"] == [asset.value]

