from uuid import uuid4

from app.discovery.crtsh import normalize_crtsh
from app.discovery.crtsh_client import SourceError
from app.schemas.target import Target
from app.discovery.service import discover


def make_target(*domains):
    return Target(organization_id=uuid4(), name="Example", authorized_domains=list(domains))


def fake_source(name_value):
    def fetcher(domain, organization_id, scan_id):
        records = [{"id": 1, "name_value": name_value.format(domain=domain)}]
        return normalize_crtsh(records, domain, organization_id, scan_id)
    return fetcher


def test_discovery_with_one_authorized_domain():
    calls = []
    def fetcher(domain, organization_id, scan_id):
        calls.append((domain, organization_id, scan_id))
        return normalize_crtsh([], domain, organization_id, scan_id)
    target, scan_id = make_target("example.com"), uuid4()
    result = discover(target, ["crt_sh"], scan_id, fetchers={"crt_sh": fetcher})
    assert [c[0] for c in calls] == ["example.com"]
    assert calls[0][1:] == (target.organization_id, scan_id)
    assert [a.value for a in result.assets] == ["example.com"]
    assert result.sources_succeeded == ["crt_sh@example.com"]
    assert result.status == "completed"


def test_multiple_domains_are_run_for_each_source_and_merged():
    target = make_target("example.com", "example.org")
    calls = []
    def fetcher(domain, organization_id, scan_id):
        calls.append(domain)
        return normalize_crtsh(
            [{"id": 1, "name_value": f"api.{domain}\nshared.example.com" if domain == "example.com" else "shared.example.com"}],
            domain, organization_id, scan_id,
        )
    result = discover(target, ["a", "b"], uuid4(), fetchers={"a": fetcher, "b": fetcher})

    assert calls == ["example.com", "example.com", "example.org", "example.org"]
    assert len(result.assets) == len({(a.asset_type, a.value) for a in result.assets})
    assert {a.value for a in result.assets} == {"example.com", "example.org", "api.example.com", "shared.example.com"}
    assert len([o for o in result.observations if o.data.get("crtsh_id") == 1]) == 4
    assert len(result.sources_succeeded) == 4
    assert result.sources_failed == {}
    assert result.status == "completed"


def test_failure_for_one_domain_preserves_successful_results_and_is_partial():
    target = make_target("example.com", "example.org")
    def fetcher(domain, organization_id, scan_id):
        if domain == "example.com":
            raise SourceError("source indisponible")
        return normalize_crtsh([], domain, organization_id, scan_id)
    result = discover(target, ["crt_sh"], uuid4(), fetchers={"crt_sh": fetcher})
    assert result.sources_succeeded == ["crt_sh@example.org"]
    assert result.sources_failed == {"crt_sh@example.com": "source indisponible"}
    assert [asset.value for asset in result.assets] == ["example.org"]
    assert result.status == "partial"


def test_unsupported_source_is_reported_for_each_authorized_domain():
    result = discover(make_target("example.com", "example.org"), ["unsupported_source"], uuid4())
    assert result.sources_failed == {
        "unsupported_source@example.com": "source non supportée",
        "unsupported_source@example.org": "source non supportée",
    }
    assert result.status == "failed"
    assert result.assets == []


def test_shodan_is_registered_but_fails_cleanly_without_key(monkeypatch):
    monkeypatch.delenv("SHODAN_API_KEY", raising=False)
    result = discover(make_target("example.com"), ["shodan"], uuid4())
    assert "absente" in result.sources_failed["shodan@example.com"]
    assert result.status == "failed"


def test_amass_is_registered_and_failure_is_reported(monkeypatch):
    from app.discovery import service
    def boom(domain):
        raise SourceError("Docker introuvable")
    monkeypatch.setattr(service, "fetch_amass", boom)
    result = discover(make_target("example.com"), ["amass"], uuid4())
    assert "Docker" in result.sources_failed["amass@example.com"]
    assert result.status == "failed"
