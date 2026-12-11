"""Normalize Shodan InternetDB records into SecurMap observations."""

from datetime import datetime, timezone
from ipaddress import ip_address
from uuid import UUID

from app.enrichment.service_identification.client import InternetDBResponseError
from app.schemas.asset import Asset
from app.schemas.common import Source
from app.schemas.observation import Observation

SOURCE = Source(
    name="shodan_internetdb",
    source_type="third_party_internet_intelligence",
    reference="https://internetdb.shodan.io/",
)
DEFAULT_CONFIDENCE = 0.7
_CPE_PLACEHOLDERS = {"", "*", "-"}


def _string_list(data: dict, key: str) -> list[str]:
    value = data.get(key, [])
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        raise InternetDBResponseError(f"InternetDB field {key!r} must be a list of strings")
    return list(dict.fromkeys(item for item in value if item))


def _ports(data: dict) -> list[int]:
    value = data.get("ports", [])
    if (
        not isinstance(value, list)
        or any(not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535 for port in value)
    ):
        raise InternetDBResponseError("InternetDB field 'ports' must be a list of valid TCP/UDP port numbers")
    return list(dict.fromkeys(value))


def _cpe_details(cpe: str) -> dict:
    """Extract only obvious CPE 2.3 fields; retain the CPE even if parsing is unsafe."""
    parts = cpe.split(":")
    if len(parts) != 13 or parts[:2] != ["cpe", "2.3"]:
        return {}
    details = {}
    for key, value in (("vendor", parts[3]), ("product", parts[4]), ("version", parts[5])):
        if value not in _CPE_PLACEHOLDERS and "\\" not in value:
            details[key] = value
    return details


def _observation(
    asset: Asset,
    scan_id: UUID,
    observation_type: str,
    data: dict,
    collected_at: datetime,
) -> Observation:
    return Observation(
        scan_id=scan_id,
        asset_id=asset.asset_id,
        source=SOURCE,
        observation_type=observation_type,
        data=data,
        confidence=DEFAULT_CONFIDENCE,
        observed_at=None,
        collected_at=collected_at,
    )


def normalize_internetdb(
    asset: Asset,
    response: dict,
    scan_id: UUID,
    collected_at: datetime | None = None,
) -> list[Observation]:
    """Convert one InternetDB response into evidence observations for an existing IP asset."""
    if not isinstance(response, dict):
        raise InternetDBResponseError("InternetDB response must be a JSON object")
    if not response:
        return []
    if response.get("detail") == "No information available":
        return []

    known_fields = {"ip", "ports", "hostnames", "cpes", "vulns", "tags", "detail"}
    if not set(response).intersection(known_fields):
        raise InternetDBResponseError("InternetDB response has no recognized fields")

    if response.get("ip") is not None:
        if not isinstance(response["ip"], str):
            raise InternetDBResponseError("InternetDB field 'ip' must be a string")
        try:
            returned_ip = ip_address(response["ip"])
            expected_ip = ip_address(asset.value)
        except ValueError as exc:
            raise InternetDBResponseError("InternetDB returned an invalid IP address") from exc
        if returned_ip != expected_ip:
            raise InternetDBResponseError("InternetDB response IP does not match the requested asset")

    ports = _ports(response)
    hostnames = _string_list(response, "hostnames")
    cpes = _string_list(response, "cpes")
    vulns = _string_list(response, "vulns")
    tags = _string_list(response, "tags")
    collected_at = collected_at or datetime.now(timezone.utc)
    observations = []

    if ports:
        observations.append(_observation(
            asset, scan_id, "reported_ports",
            {"ports": ports, "evidence": "Ports reported by Shodan InternetDB"},
            collected_at,
        ))
    if hostnames:
        observations.append(_observation(
            asset, scan_id, "hostnames",
            {"hostnames": hostnames, "evidence": "Hostnames reported by Shodan InternetDB"},
            collected_at,
        ))
    for cpe in cpes:
        data = {
            "cpe": cpe,
            "evidence": "CPE reported by Shodan InternetDB",
        }
        data.update(_cpe_details(cpe))
        observations.append(_observation(asset, scan_id, "technology", data, collected_at))
    if vulns:
        observations.append(_observation(
            asset, scan_id, "reported_cves",
            {
                "cve_ids": list(dict.fromkeys(vulns)),
                "assessment": "unverified",
                "evidence": "CVE identifiers reported by Shodan InternetDB; not independently verified",
            },
            collected_at,
        ))
    if tags:
        observations.append(_observation(
            asset, scan_id, "service_tags",
            {"tags": tags, "evidence": "Tags reported by Shodan InternetDB"},
            collected_at,
        ))
    return observations
