from uuid import uuid4

from app.discovery.crtsh import normalize_crtsh

SAMPLE = [
    {
        "id": 1,
        "issuer_name": "C=US, O=Let's Encrypt, CN=R11",
        "name_value": "api.example.com\nwww.example.com",
        "entry_timestamp": "2026-11-10T08:00:00.123",
        "not_before": "2026-11-10T07:00:00",
        "not_after": "2027-02-08T07:00:00",
    },
    {
        "id": 2,
        "issuer_name": "C=US, O=Let's Encrypt, CN=R11",
        "name_value": "*.example.com\napi.example.com",
        "entry_timestamp": "2026-11-11T09:00:00",
        "not_before": "2026-11-11T08:00:00",
        "not_after": "2027-02-09T08:00:00",
    },
    {"id": 3, "name_value": "autre-site.org"},
]


def run():
    return normalize_crtsh(SAMPLE, "example.com", uuid4(), uuid4())


def test_assets_are_deduplicated():
    assets, _ = run()
    values = sorted(a.value for a in assets)
    assert values == ["api.example.com", "example.com", "www.example.com"]


def test_one_observation_per_name_per_certificate():
    _, observations = run()
    assert len(observations) == 4  # rec1: 2, rec2: 2, rec3 ignoré


def test_subdomains_have_the_root_as_parent():
    assets, _ = run()
    root = next(a for a in assets if a.value == "example.com")
    api = next(a for a in assets if a.value == "api.example.com")
    assert api.parent_asset_id == root.asset_id
    assert root.parent_asset_id is None


def test_foreign_domain_is_ignored():
    assets, _ = run()
    assert all("autre-site" not in a.value for a in assets)
