from datetime import datetime, timezone
from uuid import uuid4

import httpx
import pytest

from app.enrichment.service_identification.client import (
    InternetDBError,
    InternetDBResponseError,
    fetch_internetdb,
)
from app.enrichment.service_identification.service import identify_services
from app.schemas.asset import Asset
from app.schemas.common import Source
from app.schemas.observation import Observation

NOW = datetime(2026, 12, 8, tzinfo=timezone.utc)
ALL_FIELDS = {
    "ip": "203.0.113.10",
    "ports": [80, 443],
    "hostnames": ["www.example.test"],
    "cpes": ["cpe:2.3:a:apache:http_server:2.4.58:*:*:*:*:*:*:*"],
    "vulns": ["CVE-2021-41773"],
    "tags": ["web", "http"],
}


def make_asset(value="203.0.113.10", asset_type="ip_address"):
    return Asset(
        organization_id=uuid4(),
        asset_type=asset_type,
        value=value,
        first_seen=NOW,
        last_seen=NOW,
    )


def test_successful_response_normalizes_all_available_fields_without_api_key():
    asset, scan_id = make_asset(), uuid4()
    requested_urls = []

    def handler(request):
        requested_urls.append(str(request.url))
        assert request.url.host == "internetdb.shodan.io"
        assert "key" not in request.url.params
        return httpx.Response(200, json=ALL_FIELDS)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        result = identify_services([asset], scan_id, client=client, collected_at=NOW)

    assert requested_urls == ["https://internetdb.shodan.io/203.0.113.10"]
    assert result.status == "completed"
    assert result.ips_succeeded == ["203.0.113.10"]
    assert result.ips_empty == []
    assert result.ips_failed == {}
    assert {observation.observation_type for observation in result.observations} == {
        "reported_ports", "hostnames", "technology", "reported_cves", "service_tags"
    }
    assert all(observation.asset_id == asset.asset_id for observation in result.observations)
    assert all(observation.scan_id == scan_id for observation in result.observations)
    assert all(observation.source.name == "shodan_internetdb" for observation in result.observations)
    technology = next(o for o in result.observations if o.observation_type == "technology")
    assert technology.data["cpe"] == ALL_FIELDS["cpes"][0]
    assert technology.data["product"] == "http_server"
    assert technology.data["version"] == "2.4.58"
    cves = next(o for o in result.observations if o.observation_type == "reported_cves")
    assert cves.data["cve_ids"] == ["CVE-2021-41773"]
    assert cves.data["assessment"] == "unverified"


def test_partial_response_creates_only_observations_for_present_fields():
    asset = make_asset()
    result = identify_services(
        [asset], uuid4(), fetcher=lambda ip: {"ports": [22], "tags": ["ssh"]}
    )
    assert {o.observation_type for o in result.observations} == {"reported_ports", "service_tags"}
    assert result.status == "completed"


def test_empty_404_and_empty_200_are_reported_as_empty_not_failed():
    asset = make_asset()
    with httpx.Client(
        transport=httpx.MockTransport(lambda request: httpx.Response(404))
    ) as client:
        no_record = identify_services([asset], uuid4(), client=client)
    assert no_record.ips_empty == ["203.0.113.10"]
    assert no_record.ips_failed == {}
    assert no_record.status == "completed"

    empty_record = identify_services([asset], uuid4(), fetcher=lambda ip: {"ip": ip, "ports": []})
    assert empty_record.ips_empty == ["203.0.113.10"]
    assert empty_record.observations == []


@pytest.mark.parametrize("failure", [httpx.ConnectError("offline"), httpx.ReadTimeout("timeout")])
def test_connection_failure_and_timeout_are_reported(failure):
    with httpx.Client(
        transport=httpx.MockTransport(lambda request: (_ for _ in ()).throw(failure))
    ) as client:
        result = identify_services([make_asset()], uuid4(), client=client)
    assert result.ips_failed
    assert result.status == "failed"


def test_http_server_errors_are_retried_then_reported(monkeypatch):
    import app.enrichment.service_identification.client as internetdb_client

    calls = []
    sleeps = []
    def handler(request):
        calls.append(request)
        return httpx.Response(503, json={})

    monkeypatch.setattr(internetdb_client.time, "sleep", sleeps.append)
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(InternetDBError, match="HTTP 503"):
            fetch_internetdb(
                "203.0.113.10", client=client, max_retries=3,
                backoff=0.1, sleep=sleeps.append,
            )
    assert len(calls) == 3
    assert sleeps == [0.1, 0.2]


def test_rate_limiting_is_retried_and_can_recover():
    statuses = iter([429, 200])
    with httpx.Client(
        transport=httpx.MockTransport(
            lambda request: httpx.Response(next(statuses), json=ALL_FIELDS)
        )
    ) as client:
        response = fetch_internetdb("203.0.113.10", client=client, sleep=lambda delay: None)
    assert response == ALL_FIELDS


@pytest.mark.parametrize(
    "response",
    [httpx.Response(200, text="not json"), httpx.Response(200, json=["unexpected"])],
)
def test_invalid_http_responses_are_reported(response):
    with httpx.Client(transport=httpx.MockTransport(lambda request: response)) as client:
        with pytest.raises(InternetDBResponseError):
            fetch_internetdb("203.0.113.10", client=client)


def test_one_ip_failure_does_not_prevent_other_ip_enrichment():
    good, bad = make_asset("203.0.113.10"), make_asset("203.0.113.11")
    def fetcher(ip):
        if ip == "203.0.113.11":
            raise InternetDBError("rate limited")
        return {"ports": [443]}

    result = identify_services([good, bad], uuid4(), fetcher=fetcher)
    assert result.status == "partial"
    assert result.ips_succeeded == ["203.0.113.10"]
    assert result.ips_failed == {"203.0.113.11": "rate limited"}
    assert len(result.observations) == 1
    assert result.observations[0].asset_id == good.asset_id


def test_existing_assets_and_observations_are_not_modified():
    asset = make_asset()
    original = Observation(
        scan_id=uuid4(),
        asset_id=asset.asset_id,
        source=Source(name="amass", source_type="passive_enumeration"),
        observation_type="network_info",
        data={"asn": "AS64496"},
        confidence=0.6,
        collected_at=NOW,
    )
    asset_before = asset.model_dump(mode="json")
    observation_before = original.model_dump(mode="json")
    result = identify_services([asset], uuid4(), fetcher=lambda ip: ALL_FIELDS)
    assert asset.model_dump(mode="json") == asset_before
    assert original.model_dump(mode="json") == observation_before
    assert all(o.observation_id != original.observation_id for o in result.observations)


def test_non_ip_assets_are_ignored_and_missing_cpe_version_is_not_invented():
    domain = make_asset("example.test", "domain")
    ip_asset = make_asset()
    response = {
        "cpes": ["cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*"],
    }
    result = identify_services([domain, ip_asset], uuid4(), fetcher=lambda ip: response)
    assert len(result.observations) == 1
    observation = result.observations[0]
    assert observation.asset_id == ip_asset.asset_id
    assert observation.data["product"] == "product"
    assert "version" not in observation.data


def test_mismatched_response_ip_is_failed_for_that_asset():
    asset = make_asset("203.0.113.10")
    result = identify_services(
        [asset], uuid4(), fetcher=lambda ip: {"ip": "203.0.113.99", "ports": [443]}
    )
    assert result.status == "failed"
    assert "does not match" in result.ips_failed["203.0.113.10"]
