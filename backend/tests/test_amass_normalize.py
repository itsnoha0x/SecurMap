from pathlib import Path
from uuid import uuid4

from app.discovery.amass import normalize_amass, parse_amass_output

FIXTURE = Path(__file__).parent / "fixtures" / "amass_example_com.txt"
TEXT = FIXTURE.read_text(encoding="utf-8")


def run(text=TEXT):
    return normalize_amass(text, "example.com", uuid4(), uuid4())


def by_value(assets, value):
    return next(a for a in assets if a.value == value)


def test_parser_reads_every_line_of_the_real_output():
    assert len(parse_amass_output(TEXT)) == 50


def test_parser_ignores_noise_crlf_and_ansi_colors():
    noisy = (
        "The enumeration has finished\r\n"
        "\x1b[32mwww.example.com\x1b[0m (FQDN) --> a_record --> 104.20.23.154 (IPAddress)\r\n"
        "ligne sans rapport\r\n"
    )
    edges = parse_amass_output(noisy)
    assert len(edges) == 1
    assert edges[0].left == "www.example.com"


def test_assets_are_the_target_names_and_their_ips_only():
    assets, _ = run()
    assert sorted(a.value for a in assets) == sorted([
        "example.com", "www.example.com",
        "104.20.23.154", "172.66.147.243",
        "2606:4700:10::6814:179a", "2606:4700:10::ac42:93f3",
    ])


def test_provider_name_servers_are_not_assets():
    assets, _ = run()
    assert not any(a.value.endswith("cloudflare.com") for a in assets)


def test_hierarchy_subdomain_has_root_parent_ip_has_none():
    assets, _ = run()
    root = by_value(assets, "example.com")
    assert by_value(assets, "www.example.com").parent_asset_id == root.asset_id
    assert by_value(assets, "104.20.23.154").parent_asset_id is None


def test_observation_counts():
    _, obs = run()
    kinds = [o.observation_type for o in obs]
    assert kinds.count("dns_record") == 10   # 6 pour example.com (2 NS + 4 IP) + 4 pour www
    assert kinds.count("network_info") == 4  # une par IP
    assert len(obs) == 14


def test_dns_record_carries_the_name_to_ip_relation():
    assets, obs = run()
    www = by_value(assets, "www.example.com")
    resolved = {
        (o.data["record_type"], o.data["resolves_to"])
        for o in obs if o.asset_id == www.asset_id and o.observation_type == "dns_record"
    }
    assert ("A", "104.20.23.154") in resolved
    assert ("AAAA", "2606:4700:10::ac42:93f3") in resolved
    assert len(resolved) == 4


def test_ns_records_are_kept_as_observations_on_the_root():
    assets, obs = run()
    root = by_value(assets, "example.com")
    ns = {o.data["value"] for o in obs
          if o.asset_id == root.asset_id and o.data.get("record_type") == "NS"}
    assert ns == {"elliott.ns.cloudflare.com", "hera.ns.cloudflare.com"}


def test_network_info_links_ip_to_netblock_asn_and_organization():
    assets, obs = run()
    ip = by_value(assets, "104.20.23.154")
    info = next(o for o in obs if o.asset_id == ip.asset_id and o.observation_type == "network_info")
    assert info.data["netblock"] == "104.20.16.0/20"
    assert info.data["asn"] == "13335"
    assert "CLOUDFLARENET - Cloudflare, Inc." in info.data["organizations"]


def test_observations_have_no_invented_date_but_keep_collection_date():
    _, obs = run()
    assert all(o.observed_at is None and o.collected_at is not None for o in obs)
    assert all(o.source.name == "amass" for o in obs)


def test_duplicated_output_gives_the_same_result():
    assets, obs = run(TEXT + "\n" + TEXT)
    assert len(assets) == 6
    assert len(obs) == 14


def test_empty_output_gives_only_the_root():
    assets, obs = run("")
    assert [a.value for a in assets] == ["example.com"]
    assert obs == []
