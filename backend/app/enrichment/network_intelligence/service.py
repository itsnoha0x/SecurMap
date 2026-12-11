"""Coordinate passive RDAP, BGP, and published provider-range enrichment."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from ipaddress import ip_address, ip_network
from typing import Callable
from uuid import UUID

import httpx

from app.enrichment.network_intelligence import clients
from app.enrichment.network_intelligence.clients import IntelligenceError
from app.schemas.asset import Asset, AssetType
from app.schemas.common import Source
from app.schemas.observation import Observation

RDAP_SOURCE = Source(name="rdap", source_type="network_registration", reference="https://data.iana.org/rdap/")
BGP_SOURCE = Source(name="ripestat", source_type="bgp_routing", reference="https://stat.ripe.net/")
PROVIDER_SOURCE = Source(name="published_provider_ranges", source_type="provider_range_intelligence")
Fetcher = Callable[[str], object]
SOURCE_FETCHERS = {
    "rdap": clients.fetch_rdap,
    "bgp": clients.fetch_bgp,
    "provider_ranges": clients.fetch_provider_matches,
}
SOURCE_SCHEMAS = {
    "rdap": (RDAP_SOURCE, "rdap_registration"),
    "bgp": (BGP_SOURCE, "bgp_routing"),
    "provider_ranges": (PROVIDER_SOURCE, "provider_range_match"),
}


@dataclass
class NetworkIntelligenceResult:
    observations: list[Observation] = field(default_factory=list)
    sources_succeeded: dict[str, list[str]] = field(default_factory=dict)
    sources_empty: dict[str, list[str]] = field(default_factory=dict)
    sources_failed: dict[str, dict[str, str]] = field(default_factory=dict)

    @property
    def status(self) -> str:
        failures = sum(map(len, self.sources_failed.values()))
        successes = sum(map(len, self.sources_succeeded.values()))
        empty = sum(map(len, self.sources_empty.values()))
        if not failures:
            return "completed"
        return "partial" if successes or empty else "failed"


def _entity_names(entities: object) -> list[str]:
    names: list[str] = []
    if not isinstance(entities, list):
        return names
    for entity in entities:
        if not isinstance(entity, dict):
            continue
        vcard = entity.get("vcardArray")
        if isinstance(vcard, list) and len(vcard) == 2 and isinstance(vcard[1], list):
            for item in vcard[1]:
                if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                    value = item[3]
                    if isinstance(value, str) and value:
                        names.append(value)
    return list(dict.fromkeys(names))


def _rdap_data(ip: str, record: object, lookup_at: datetime) -> dict | None:
    if not isinstance(record, dict):
        raise IntelligenceError("RDAP response must be an object")
    data: dict = {"ip": ip, "lookup_at": lookup_at.isoformat()}
    cidrs = record.get("cidr0_cidrs")
    if isinstance(cidrs, list):
        normalized = []
        for item in cidrs:
            if not isinstance(item, dict) or not isinstance(item.get("v4") or item.get("v6"), str):
                continue
            family = 4 if item.get("v4") else 6
            prefix = item.get("length")
            if not isinstance(prefix, int) or isinstance(prefix, bool):
                continue
            normalized.append(f"{item['v' + str(family)]}/{prefix}")
        if normalized:
            data["network_ranges"] = list(dict.fromkeys(normalized))
    for key in ("name", "handle", "type", "port43"):
        if isinstance(record.get(key), str) and record[key]:
            data[key] = record[key]
    for key in ("country", "startAddress", "endAddress", "ipVersion"):
        if isinstance(record.get(key), str) and record[key]:
            data[key] = record[key]
    events = record.get("events")
    if isinstance(events, list):
        relevant_events = [
            {"action": event["eventAction"], "date": event["eventDate"]}
            for event in events
            if isinstance(event, dict)
            and isinstance(event.get("eventAction"), str)
            and isinstance(event.get("eventDate"), str)
        ]
        if relevant_events:
            data["registration_events"] = relevant_events
    entities = _entity_names(record.get("entities"))
    if entities:
        data["registered_entities"] = entities
    links = record.get("links")
    if isinstance(links, list):
        for link in links:
            if isinstance(link, dict) and link.get("rel") == "self" and isinstance(link.get("href"), str):
                data["rdap_url"] = link["href"]
                break
    return data if len(data) > 2 else None


def _normalize_bgp(ip: str, record: object, lookup_at: datetime) -> dict | None:
    if not isinstance(record, dict):
        raise IntelligenceError("BGP response must be an object")
    prefix = record.get("prefix")
    asns = record.get("asns")
    data: dict = {"queried_ip": ip, "lookup_at": lookup_at.isoformat()}
    if isinstance(prefix, str):
        data["announced_prefix"] = prefix
    if isinstance(asns, list):
        valid_asns = [asn for asn in asns if isinstance(asn, int) and not isinstance(asn, bool)]
        if valid_asns:
            data["origin_asns"] = [f"AS{asn}" for asn in valid_asns]
            organizations = record.get("asn_organisations", {})
            if isinstance(organizations, dict):
                data["asn_organisations"] = {
                    f"AS{asn}": organizations[str(asn)]
                    for asn in valid_asns
                    if isinstance(organizations.get(str(asn)), str)
                }
    return data if len(data) > 2 else None


def enrich_network_intelligence(
    assets: list[Asset],
    scan_id: UUID,
    *,
    client: httpx.Client | None = None,
    fetchers: dict[str, Fetcher] | None = None,
    collected_at: datetime | None = None,
) -> NetworkIntelligenceResult:
    """Enrich only existing IP assets. Failures are isolated by source and IP."""
    collected_at = collected_at or datetime.now(timezone.utc)
    fetchers = SOURCE_FETCHERS if fetchers is None else fetchers
    own_client = client is None and fetchers is SOURCE_FETCHERS
    if own_client:
        client = httpx.Client(timeout=clients.TIMEOUT_SECONDS, headers={"User-Agent": "SecurMap-passive-recon/1.0"})
    result = NetworkIntelligenceResult()
    try:
        for asset in assets:
            if asset.asset_type != AssetType.ip_address:
                continue
            try:
                ip = str(ip_address(asset.value))
            except ValueError:
                for source_name in SOURCE_SCHEMAS:
                    result.sources_failed.setdefault(source_name, {})[asset.value] = "Invalid IP asset value"
                continue
            for source_name, (source, observation_type) in SOURCE_SCHEMAS.items():
                try:
                    fetch = fetchers[source_name]
                    if fetchers is SOURCE_FETCHERS:
                        raw = fetch(ip, client)
                    else:
                        raw = fetch(ip)
                    if source_name == "rdap":
                        data = None if raw is None else _rdap_data(ip, raw, collected_at)
                    elif source_name == "bgp":
                        data = None if raw is None else _normalize_bgp(ip, raw, collected_at)
                    else:
                        provider_errors: list[str] = []
                        if isinstance(raw, dict):
                            provider_errors = raw.get("errors", [])
                            raw = raw.get("matches", [])
                        if not isinstance(provider_errors, list) or any(not isinstance(error, str) for error in provider_errors):
                            raise IntelligenceError("Provider range errors have an invalid format")
                        if not isinstance(raw, list):
                            raise IntelligenceError("Provider range result must be a list")
                        data = []
                        for match in raw:
                            if not isinstance(match, dict) or not all(isinstance(match.get(key), str) for key in ("provider", "range", "source_url")):
                                raise IntelligenceError("Provider range match has an invalid format")
                            network = ip_network(match["range"], strict=False)
                            if ip_address(ip) not in network:
                                continue
                            data.append({**match, "matched_range": str(network)})
                    if not data and not (source_name == "provider_ranges" and provider_errors):
                        result.sources_empty.setdefault(source_name, []).append(ip)
                        continue
                    entries = data if source_name == "provider_ranges" else [data]
                    result.observations.extend(
                        Observation(
                            scan_id=scan_id,
                            asset_id=asset.asset_id,
                            source=source,
                            observation_type=observation_type,
                            data=entry,
                            confidence=0.7,
                            observed_at=None,
                            collected_at=collected_at,
                        )
                        for entry in entries
                    )
                    if data:
                        result.sources_succeeded.setdefault(source_name, []).append(ip)
                    if source_name == "provider_ranges" and provider_errors:
                        result.sources_failed.setdefault(source_name, {})[ip] = "; ".join(provider_errors)
                except Exception as exc:
                    result.sources_failed.setdefault(source_name, {})[ip] = f"{type(exc).__name__}: {exc}"
    finally:
        if own_client and client is not None:
            client.close()
    return result
