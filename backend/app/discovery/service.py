from dataclasses import dataclass, field
from typing import Callable
from uuid import UUID, uuid4
from app.discovery.shodan import normalize_shodan
from app.discovery.shodan_client import fetch_shodan_dns
from app.discovery.crtsh import normalize_crtsh
from app.discovery.crtsh_client import SourceError, fetch_crtsh
from app.schemas.target import Target
from app.schemas.asset import Asset
from app.schemas.observation import Observation
from app.discovery.amass import normalize_amass
from app.discovery.amass_client import fetch_amass

Fetcher = Callable[[str, UUID, UUID], tuple[list[Asset], list[Observation]]]


def _crtsh_fetcher(domain: str, organization_id: UUID, scan_id: UUID):
    records = fetch_crtsh(domain)
    return normalize_crtsh(
        records, domain, organization_id, scan_id
    )


def _shodan_fetcher(domain: str, organization_id: UUID, scan_id: UUID):
    records = fetch_shodan_dns(domain)
    return normalize_shodan(records, domain, organization_id, scan_id)

def _amass_fetcher(domain: str, organization_id: UUID, scan_id: UUID):
    text = fetch_amass(domain)
    return normalize_amass(text, domain, organization_id, scan_id)

DEFAULT_FETCHERS: dict[str, Fetcher] = {
    "crt_sh": _crtsh_fetcher,
    "shodan": _shodan_fetcher,
    "amass": _amass_fetcher,
}


@dataclass
class DiscoveryResult:
    assets: list[Asset] = field(default_factory=list)
    observations: list[Observation] = field(default_factory=list)
    sources_succeeded: list[str] = field(default_factory=list)
    sources_failed: dict[str, str] = field(default_factory=dict)

    @property
    def status(self) -> str:
        if not self.sources_failed:
            return "completed"
        return "partial" if self.sources_succeeded else "failed"


def _merge(batches):
    """Fusionne les assets identiques (même type + même valeur) venant de sources différentes."""
    canonical: dict[tuple, Asset] = {}
    id_map: dict[UUID, UUID] = {}
    for assets, _ in batches:
        for asset in assets:
            key = (asset.asset_type, asset.value)
            canonical.setdefault(key, asset)
            id_map[asset.asset_id] = canonical[key].asset_id

    merged_assets = [
        a.model_copy(update={"parent_asset_id": id_map.get(a.parent_asset_id)})
        for a in canonical.values()
    ]
    merged_obs = [
        o.model_copy(update={"asset_id": id_map[o.asset_id]})
        for _, observations in batches
        for o in observations
    ]
    return merged_assets, merged_obs


def discover(
    target: Target,
    sources: list[str],
    scan_id: UUID,
    fetchers: dict[str, Fetcher] | None = None,
) -> DiscoveryResult:
    fetchers = DEFAULT_FETCHERS if fetchers is None else fetchers
    batches, succeeded, failed = [], [], {}

    for domain in target.authorized_domains:
        for name in sources:
            execution = f"{name}@{domain}"
            fetcher = fetchers.get(name)
            if fetcher is None:
                failed[execution] = "source non supportée"
                continue
            try:
                batches.append(fetcher(domain, target.organization_id, scan_id))
                succeeded.append(execution)
            except SourceError as exc:
                failed[execution] = str(exc)

    assets, observations = _merge(batches)
    return DiscoveryResult(assets, observations, succeeded, failed)


def discover_assets(target: Target, sources: list[str]) -> list[Asset]:
    """Interface demandée par le cahier des charges (section 4.1)."""
    return discover(target, sources, uuid4()).assets
