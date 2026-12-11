from uuid import uuid4

from app.discovery.shodan import normalize_shodan

SAMPLE = [
    {"subdomain": "", "type": "A", "value": "93.184.216.34",
     "last_seen": "2026-11-20T10:00:00.000000", "ports": [80, 443]},
    {"subdomain": "api", "type": "A", "value": "203.0.113.7", "ports": [443]},
    {"subdomain": "api", "type": "MX", "value": "mail.example.com"},
    {"subdomain": "bad", "type": "A", "value": "pas-une-ip"},
]


def run():
    return normalize_shodan(SAMPLE, "example.com", uuid4(), uuid4())


def test_creates_domain_and_ip_assets_only_for_valid_records():
    assets, _ = run()
    assert sorted(a.value for a in assets) == [
        "203.0.113.7", "93.184.216.34", "api.example.com", "example.com",
    ]


def test_dns_observation_carries_the_ip_relation():
    assets, observations = run()
    api = next(a for a in assets if a.value == "api.example.com")
    dns = [o for o in observations
           if o.asset_id == api.asset_id and o.observation_type == "dns_record"]
    assert dns[0].data["resolves_to"] == "203.0.113.7"


def test_subdomain_has_root_parent_and_ip_has_none():
    assets, _ = run()
    root = next(a for a in assets if a.value == "example.com")
    api = next(a for a in assets if a.value == "api.example.com")
    ip = next(a for a in assets if a.value == "203.0.113.7")
    assert api.parent_asset_id == root.asset_id
    assert ip.parent_asset_id is None


def test_observation_count():
    _, observations = run()
    assert len(observations) == 4  # 2 dns_record + 2 reported_ports
