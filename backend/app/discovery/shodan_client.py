import os
import time

import httpx
from dotenv import load_dotenv

from app.discovery.crtsh_client import RETRYABLE_STATUS, SourceError

SHODAN_DNS_URL = "https://api.shodan.io/dns/domain/{domain}"

# Local development convenience. Existing process environment values take precedence.
load_dotenv(override=False)


def _get_page(client, url, params, max_retries, backoff, sleep) -> dict:
    last_error = "erreur inconnue"
    for attempt in range(max_retries):
        try:
            resp = client.get(url, params=params)
        except httpx.TransportError as exc:
            # On n'écrit que le type d'erreur : le message httpx pourrait contenir l'URL, donc la clé.
            last_error = type(exc).__name__
        else:
            if resp.status_code == 200:
                try:
                    data = resp.json()
                except ValueError:
                    raise SourceError("Shodan a renvoyé un JSON invalide")
                if not isinstance(data, dict):
                    raise SourceError("format inattendu de la réponse Shodan")
                return data
            if resp.status_code == 404:
                return {"data": [], "more": False}
            if resp.status_code == 401:
                raise SourceError("clé API Shodan invalide")
            if resp.status_code == 402:
                raise SourceError("plan Shodan insuffisant ou crédits épuisés")
            if resp.status_code in RETRYABLE_STATUS:
                last_error = f"HTTP {resp.status_code}"
            else:
                raise SourceError(f"Shodan a répondu HTTP {resp.status_code}")

        if attempt < max_retries - 1:
            sleep(backoff ** attempt)

    raise SourceError(f"Shodan indisponible après {max_retries} essais ({last_error})")


def fetch_shodan_dns(
    domain: str,
    api_key: str | None = None,
    client: httpx.Client | None = None,
    max_retries: int = 3,
    timeout: float = 30.0,
    backoff: float = 2.0,
    max_pages: int = 3,
    sleep=time.sleep,
) -> list[dict]:
    """Récupère les enregistrements DNS connus de Shodan pour un domaine."""
    api_key = api_key or os.environ.get("SHODAN_API_KEY")
    if not api_key:
        raise SourceError("clé API Shodan absente (variable SHODAN_API_KEY)")

    own_client = client is None
    if client is None:
        client = httpx.Client(timeout=timeout, headers={"User-Agent": "SecurMap-passive-recon/1.0"})

    records: list[dict] = []
    try:
        for page in range(1, max_pages + 1):
            data = _get_page(
                client,
                SHODAN_DNS_URL.format(domain=domain),
                {"key": api_key, "page": page},
                max_retries, backoff, sleep,
            )
            records.extend(data.get("data", []))
            if not data.get("more"):
                break
        return records
    finally:
        if own_client:
            client.close()
