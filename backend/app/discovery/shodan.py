import ipaddress
from datetime import datetime, timezone
from uuid import UUID

from app.schemas.asset import Asset, AssetType
from app.schemas.common import Source
from app.schemas.observation import Observation

SOURCE = Source(
    name="shodan",
    source_type="passive_dns_internet_scan",
    reference="https://api.shodan.io",
)
def _parse_date(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value).replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def normalize_shodan(
    records: list[dict],
    root_domain: str,
    organization_id: UUID,
    scan_id: UUID,
    collected_at: datetime | None = None,
) -> tuple[list[Asset], list[Observation]]:
    collected_at = collected_at or datetime.now(timezone.utc)
    root = root_domain.lower().strip(".")
    assets: dict[tuple, Asset] = {}

    def get_asset(asset_type: AssetType, value: str, parent: Asset | None = None) -> Asset:
        key = (asset_type, value)
        if key not in assets:
            assets[key] = Asset(
                organization_id=organization_id,
                asset_type=asset_type,
                value=value,
                parent_asset_id=parent.asset_id if parent else None,
                first_seen=collected_at,
                last_seen=collected_at,
            )
        return assets[key]

    root_asset = get_asset(AssetType.domain, root)
    observations: list[Observation] = []

    def observe(asset: Asset, obs_type: str, data: dict, observed_at):
        observations.append(
            Observation(
                scan_id=scan_id,
                asset_id=asset.asset_id,
                source=SOURCE,
                observation_type=obs_type,
                data=data,
                observed_at=observed_at,
                collected_at=collected_at,
            )
        )

    for rec in records:
        if rec.get("type") not in ("A", "AAAA"):
            continue  # CNAME, MX, TXT... : à traiter plus tard
        try:
            ip = str(ipaddress.ip_address(rec.get("value", "")))
        except ValueError:
            continue

        label = (rec.get("subdomain") or "").strip().lower()
        if label:
            name_asset = get_asset(AssetType.subdomain, f"{label}.{root}", root_asset)
        else:
            name_asset = root_asset
        ip_asset = get_asset(AssetType.ip_address, ip)

        observed_at = _parse_date(rec.get("last_seen"))
        ports = rec.get("ports") or []

        # Cette observation porte la relation "nom -> IP" (futur RESOLVES_TO dans Neo4j).
        observe(
            name_asset,
            "dns_record",
            {"record_type": rec["type"], "resolves_to": ip, "ports": ports},
            observed_at,
        )
        if ports:
            observe(ip_asset, "reported_ports", {"ports": ports, "hostname": name_asset.value}, observed_at)

    return list(assets.values()), observations
