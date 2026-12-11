"""Coordinate passive InternetDB enrichment for discovered IP assets."""

from dataclasses import dataclass, field
from datetime import datetime
from ipaddress import ip_address
from typing import Callable
from uuid import UUID

import httpx

from app.enrichment.service_identification.client import (
    DEFAULT_TIMEOUT_SECONDS,
    InternetDBError,
    fetch_internetdb,
)
from app.enrichment.service_identification.normalizer import normalize_internetdb
from app.schemas.asset import Asset, AssetType
from app.schemas.observation import Observation

Fetcher = Callable[[str], dict | None]


@dataclass
class ServiceIdentificationResult:
    observations: list[Observation] = field(default_factory=list)
    ips_succeeded: list[str] = field(default_factory=list)
    ips_empty: list[str] = field(default_factory=list)
    ips_failed: dict[str, str] = field(default_factory=dict)

    @property
    def status(self) -> str:
        if not self.ips_failed:
            return "completed"
        return "partial" if self.ips_succeeded or self.ips_empty else "failed"


def _run_enrichment(
    assets: list[Asset],
    scan_id: UUID,
    fetch: Fetcher,
    collected_at: datetime | None,
) -> ServiceIdentificationResult:
    result = ServiceIdentificationResult()
    assets_by_ip: dict[str, list[Asset]] = {}
    for asset in assets:
        if asset.asset_type != AssetType.ip_address:
            continue
        try:
            normalized_ip = str(ip_address(asset.value))
        except ValueError:
            result.ips_failed[asset.value] = "Invalid IP asset value"
            continue
        assets_by_ip.setdefault(normalized_ip, []).append(asset)

    for ip, matching_assets in assets_by_ip.items():
        try:
            response = fetch(ip)
            if response is None:
                result.ips_empty.append(ip)
                continue
            observations = [
                observation
                for asset in matching_assets
                for observation in normalize_internetdb(asset, response, scan_id, collected_at)
            ]
        except InternetDBError as exc:
            result.ips_failed[ip] = str(exc)
            continue
        except Exception as exc:
            # An injected fetcher or malformed provider record must not stop other IPs.
            result.ips_failed[ip] = f"{type(exc).__name__}: {exc}"
            continue

        if observations:
            result.observations.extend(observations)
            result.ips_succeeded.append(ip)
        else:
            result.ips_empty.append(ip)
    return result


def identify_services(
    assets: list[Asset],
    scan_id: UUID,
    *,
    client: httpx.Client | None = None,
    fetcher: Fetcher | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    collected_at: datetime | None = None,
) -> ServiceIdentificationResult:
    """Enrich existing IP assets; returns observations and per-IP outcomes separately.

    A supplied fetcher is useful for deterministic unit tests. Otherwise a single
    reusable HTTP client is used for all eligible IPs. No target IP is contacted;
    requests go only to Shodan InternetDB.
    """
    if fetcher is not None:
        return _run_enrichment(assets, scan_id, fetcher, collected_at)

    if client is not None:
        return _run_enrichment(
            assets,
            scan_id,
            lambda ip: fetch_internetdb(ip, client=client, timeout=timeout),
            collected_at,
        )

    with httpx.Client(
        timeout=timeout,
        headers={"User-Agent": "SecurMap-passive-recon/1.0"},
    ) as shared_client:
        return _run_enrichment(
            assets,
            scan_id,
            lambda ip: fetch_internetdb(ip, client=shared_client, timeout=timeout),
            collected_at,
        )
