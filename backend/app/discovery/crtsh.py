from datetime import datetime, timezone
from uuid import UUID

from app.schemas.asset import Asset, AssetType
from app.schemas.common import Source
from app.schemas.observation import Observation

SOURCE = Source(
    name="crt_sh",
    source_type="certificate_transparency",
    reference="https://crt.sh",
)

def _parse_date(value: str | None) -> datetime | None:
    if not value:
        return None
    return datetime.fromisoformat(value).replace(tzinfo=timezone.utc)


def normalize_crtsh(
    records: list[dict],
    root_domain: str,
    organization_id: UUID,
    scan_id: UUID,
    collected_at: datetime | None = None,
) -> tuple[list[Asset], list[Observation]]:
    """Transforme la réponse brute de crt.sh en Asset + Observation."""
    collected_at = collected_at or datetime.now(timezone.utc)
    root = root_domain.lower().strip(".")

    # L'asset racine existe toujours : les sous-domaines y seront rattachés.
    root_asset = Asset(
        organization_id=organization_id,
        asset_type=AssetType.domain,
        value=root,
        first_seen=collected_at,
        last_seen=collected_at,
    )
    assets: dict[str, Asset] = {root: root_asset}  # dict = déduplication
    observations: list[Observation] = []

    for rec in records:
        observed_at = _parse_date(rec.get("entry_timestamp"))
        for raw_name in rec.get("name_value", "").splitlines():
            name = raw_name.strip().lower()
            if not name:
                continue
            is_wildcard = name.startswith("*.")
            name = name.removeprefix("*.")

            # Un certificat peut citer d'autres domaines : on les ignore ici.
            # (Leur attribution relève d'une étape distincte.)
            if name != root and not name.endswith("." + root):
                continue

            if name not in assets:
                assets[name] = Asset(
                    organization_id=organization_id,
                    asset_type=AssetType.subdomain,
                    value=name,
                    parent_asset_id=root_asset.asset_id,
                    first_seen=collected_at,
                    last_seen=collected_at,
                )

            observations.append(
                Observation(
                    scan_id=scan_id,
                    asset_id=assets[name].asset_id,
                    source=SOURCE,
                    observation_type="certificate_name",
                    data={
                        "crtsh_id": rec.get("id"),
                        "issuer_name": rec.get("issuer_name"),
                        "not_before": rec.get("not_before"),
                        "not_after": rec.get("not_after"),
                        "wildcard": is_wildcard,
                    },
                    observed_at=observed_at,
                    collected_at=collected_at,
                )
            )

    return list(assets.values()), observations
