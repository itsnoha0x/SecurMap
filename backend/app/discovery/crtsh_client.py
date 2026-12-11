import time

import httpx

CRTSH_URL = "https://crt.sh/"
RETRYABLE_STATUS = {429, 500, 502, 503, 504}


class SourceError(Exception):
    """La source est indisponible ou sa réponse est inutilisable."""


def fetch_crtsh(
    domain: str,
    client: httpx.Client | None = None,
    max_retries: int = 3,
    timeout: float = 30.0,
    backoff: float = 2.0,
    sleep=time.sleep,
) -> list[dict]:
    """Récupère les certificats connus de crt.sh pour *.domain (réponse brute)."""
    own_client = client is None
    if client is None:
        client = httpx.Client(
            timeout=timeout,
            headers={"User-Agent": "SecurMap-passive-recon/1.0"},
        )
    params = {"q": f"%.{domain}", "output": "json"}
    last_error = "erreur inconnue"

    try:
        for attempt in range(max_retries):
            try:
                resp = client.get(CRTSH_URL, params=params)
            except httpx.TransportError as exc:  # inclut les timeouts
                last_error = f"{type(exc).__name__}"
            else:
                if resp.status_code == 200:
                    if not resp.text.strip():
                        return []  # aucun certificat trouvé
                    try:
                        data = resp.json()
                    except ValueError:
                        raise SourceError("crt.sh a renvoyé un JSON invalide")
                    if not isinstance(data, list):
                        raise SourceError("format inattendu de la réponse crt.sh")
                    return data
                if resp.status_code in RETRYABLE_STATUS:
                    last_error = f"HTTP {resp.status_code}"
                else:
                    raise SourceError(f"crt.sh a répondu HTTP {resp.status_code}")

            if attempt < max_retries - 1:
                sleep(backoff ** attempt)  # 1 s, puis 2 s, puis 4 s...

        raise SourceError(f"crt.sh indisponible après {max_retries} essais ({last_error})")
    finally:
        if own_client:
            client.close()