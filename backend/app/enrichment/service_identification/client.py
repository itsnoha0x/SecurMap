"""HTTP client for Shodan InternetDB; this does not contact target IPs."""

import time

import httpx

INTERNETDB_URL = "https://internetdb.shodan.io/{ip}"
DEFAULT_TIMEOUT_SECONDS = 10.0
DEFAULT_MAX_RETRIES = 3
DEFAULT_BACKOFF_SECONDS = 0.5
RETRYABLE_STATUS = {408, 429, 500, 502, 503, 504}


class InternetDBError(RuntimeError):
    """A request to Shodan InternetDB failed."""


class InternetDBResponseError(InternetDBError):
    """InternetDB returned invalid JSON or an unexpected response format."""


def fetch_internetdb(
    ip: str,
    client: httpx.Client | None = None,
    max_retries: int = DEFAULT_MAX_RETRIES,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    backoff: float = DEFAULT_BACKOFF_SECONDS,
    sleep=time.sleep,
) -> dict | None:
    """Fetch one IP's public InternetDB record; `None` means no record (HTTP 404)."""
    if max_retries < 1:
        raise ValueError("max_retries must be at least one")
    own_client = client is None
    if client is None:
        client = httpx.Client(
            timeout=timeout,
            headers={"User-Agent": "SecurMap-passive-recon/1.0"},
        )

    last_error = "unknown error"
    try:
        for attempt in range(max_retries):
            try:
                response = client.get(INTERNETDB_URL.format(ip=ip))
            except httpx.TransportError as exc:
                last_error = type(exc).__name__
            else:
                if response.status_code in {204, 404}:
                    return None
                if response.status_code == 200:
                    try:
                        data = response.json()
                    except ValueError as exc:
                        raise InternetDBResponseError("InternetDB returned invalid JSON") from exc
                    if not isinstance(data, dict):
                        raise InternetDBResponseError("InternetDB response must be a JSON object")
                    return data
                if response.status_code in RETRYABLE_STATUS:
                    last_error = f"HTTP {response.status_code}"
                else:
                    raise InternetDBError(f"InternetDB returned HTTP {response.status_code}")

            if attempt < max_retries - 1:
                sleep(backoff * (2 ** attempt))

        raise InternetDBError(
            f"InternetDB unavailable after {max_retries} attempts ({last_error})"
        )
    finally:
        if own_client:
            client.close()
