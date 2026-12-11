"""Public network-intelligence lookups; requests are only to intelligence APIs."""

from datetime import datetime, timezone
from ipaddress import ip_address, ip_network
import time
from typing import Any
from urllib.parse import quote

import httpx

TIMEOUT_SECONDS = 10.0
RETRIES = 3
BACKOFF_SECONDS = 0.25
RETRYABLE = {408, 429, 500, 502, 503, 504}
RDAP_BOOTSTRAP = {
    4: "https://data.iana.org/rdap/ipv4.json",
    6: "https://data.iana.org/rdap/ipv6.json",
}
RIPESTAT = "https://stat.ripe.net/data"
PROVIDER_URLS = {
    "cloudflare": (
        "https://www.cloudflare.com/ips-v4",
        "https://www.cloudflare.com/ips-v6",
    ),
    "fastly": ("https://api.fastly.com/public-ip-list",),
}
PROVIDER_CACHE_TTL_SECONDS = 6 * 60 * 60
_provider_cache: tuple[float, list[dict[str, str]], list[str]] | None = None
_rdap_bootstrap_cache: dict[int, tuple[float, list[tuple[Any, list[str]]]]] = {}


class IntelligenceError(RuntimeError):
    """A public intelligence source failed or returned malformed data."""


def _get_response(client: httpx.Client, url: str, params: dict | None = None) -> httpx.Response | None:
    last_error = "unknown error"
    for attempt in range(RETRIES):
        try:
            response = client.get(url, params=params)
        except httpx.TransportError as exc:
            last_error = type(exc).__name__
        else:
            if response.status_code == 404:
                return None
            if response.status_code in RETRYABLE:
                last_error = f"HTTP {response.status_code}"
            elif response.status_code != 200:
                raise IntelligenceError(f"{url} returned HTTP {response.status_code}")
            else:
                return response
        if attempt < RETRIES - 1:
            time.sleep(BACKOFF_SECONDS * (2 ** attempt))
    raise IntelligenceError(f"{url} unavailable after {RETRIES} attempts ({last_error})")


def _get_json(client: httpx.Client, url: str, params: dict | None = None) -> Any:
    response = _get_response(client, url, params)
    if response is None:
        return None
    try:
        return response.json()
    except ValueError as exc:
        raise IntelligenceError(f"{url} returned invalid JSON") from exc


def fetch_rdap(ip: str, client: httpx.Client) -> dict | None:
    address = ip_address(ip)
    family = address.version
    now = time.monotonic()
    cached = _rdap_bootstrap_cache.get(family)
    if cached is None or now - cached[0] >= PROVIDER_CACHE_TTL_SECONDS:
        data = _get_json(client, RDAP_BOOTSTRAP[family])
        # IANA bootstrap files use the current object form: {services: [...]};
        # accept the legacy three-element array as well for mirrors/older fixtures.
        if isinstance(data, dict):
            services = data.get("services")
        elif isinstance(data, list) and len(data) >= 3:
            services = data[2]
        else:
            services = None
        if not isinstance(services, list):
            raise IntelligenceError("IANA RDAP bootstrap has an invalid format")
        entries = []
        try:
            for group in services:
                if not isinstance(group, list) or len(group) != 2 or not isinstance(group[0], list) or not isinstance(group[1], list):
                    raise ValueError("invalid bootstrap service entry")
                for block in group[0]:
                    network = ip_network(block, strict=False)
                    if network.version == family:
                        entries.append((network, [url for url in group[1] if isinstance(url, str)]))
        except (IndexError, TypeError, ValueError) as exc:
            raise IntelligenceError("IANA RDAP bootstrap contains invalid entries") from exc
        cached = (now, entries)
        _rdap_bootstrap_cache[family] = cached
    matching = [(network, urls) for network, urls in cached[1] if address in network]
    if not matching:
        return None
    _, urls = max(matching, key=lambda item: item[0].prefixlen)
    if not urls:
        return None
    response = _get_json(client, f"{urls[0].rstrip('/')}/ip/{quote(str(address), safe=':')}")
    if response is not None and not isinstance(response, dict):
        raise IntelligenceError("RDAP response must be a JSON object")
    return response


def fetch_bgp(ip: str, client: httpx.Client) -> dict | None:
    response = _get_json(client, f"{RIPESTAT}/network-info/data.json", {"resource": ip})
    if response is None:
        return None
    if not isinstance(response, dict) or not isinstance(response.get("data"), dict):
        raise IntelligenceError("RIPEstat network-info response has an invalid format")
    data = response["data"]
    prefix = data.get("prefix")
    asns = data.get("asns", [])
    if prefix is not None:
        try:
            if ip_address(ip) not in ip_network(prefix, strict=False):
                raise IntelligenceError("RIPEstat returned a prefix that does not contain the queried IP")
        except ValueError as exc:
            raise IntelligenceError("RIPEstat returned an invalid prefix") from exc
    if not isinstance(asns, list):
        raise IntelligenceError("RIPEstat returned invalid ASN values")
    normalized_asns = []
    for value in asns:
        if isinstance(value, int) and not isinstance(value, bool):
            asn = value
        elif isinstance(value, str):
            raw = value.upper().removeprefix("AS")
            if not raw.isdecimal():
                raise IntelligenceError("RIPEstat returned invalid ASN values")
            asn = int(raw)
        else:
            raise IntelligenceError("RIPEstat returned invalid ASN values")
        if asn <= 0:
            raise IntelligenceError("RIPEstat returned invalid ASN values")
        normalized_asns.append(asn)
    asns = list(dict.fromkeys(normalized_asns))
    orgs: dict[str, str] = {}
    for asn in asns:
        overview = _get_json(client, f"{RIPESTAT}/as-overview/data.json", {"resource": f"AS{asn}"})
        if isinstance(overview, dict):
            holder = overview.get("data", {}).get("holder") if isinstance(overview.get("data"), dict) else None
            if isinstance(holder, str) and holder:
                orgs[str(asn)] = holder
    return {"prefix": prefix, "asns": asns, "asn_organisations": orgs}


def _provider_ranges(client: httpx.Client) -> tuple[list[dict[str, str]], list[str]]:
    global _provider_cache
    now = time.monotonic()
    if _provider_cache is not None and now - _provider_cache[0] < PROVIDER_CACHE_TTL_SECONDS:
        return _provider_cache[1], _provider_cache[2]
    ranges: list[dict[str, str]] = []
    errors = []
    for provider, urls in PROVIDER_URLS.items():
        for url in urls:
            try:
                response = _get_response(client, url)
                if response is None:
                    raise IntelligenceError(f"{url} returned HTTP 404")
                if provider == "fastly":
                    data = response.json()
                    values = data.get("addresses", []) + data.get("ipv6_addresses", [])
                else:
                    values = response.text.splitlines()
                if not isinstance(values, list):
                    raise ValueError("range list is not an array")
                for value in values:
                    network = ip_network(value, strict=False)
                    ranges.append({
                        "provider": provider,
                        "range": str(network),
                        "source_url": url,
                        "ranges_retrieved_at": datetime.now(timezone.utc).isoformat(),
                    })
            except (httpx.HTTPError, IntelligenceError, ValueError, TypeError, KeyError) as exc:
                errors.append(f"{provider} ({url}): {type(exc).__name__}: {exc}")
    if not ranges:
        raise IntelligenceError("provider range sources unavailable: " + "; ".join(errors))
    _provider_cache = (now, ranges, errors)
    return ranges, errors


def fetch_provider_matches(ip: str, client: httpx.Client) -> dict[str, object]:
    address = ip_address(ip)
    matches = []
    ranges, errors = _provider_ranges(client)
    for item in ranges:
        if address in ip_network(item["range"]):
            matches.append(item)
    return {"matches": matches, "errors": errors}


def clear_caches() -> None:
    """Clear process-local caches; exposed for deterministic tests/maintenance."""
    global _provider_cache
    _provider_cache = None
    _rdap_bootstrap_cache.clear()
