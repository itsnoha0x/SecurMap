import os
import re
import subprocess
from uuid import uuid4

from app.discovery.crtsh_client import SourceError

DEFAULT_IMAGE = "caffix/amass"
DEFAULT_TIMEOUT_MINUTES = 5

# Domaine strict : empêche toute valeur qui ressemblerait à une option de commande.
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
IMAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:@-]*$")


def _timeout_minutes(value: int | None) -> int:
    if value is None:
        try:
            value = int(os.environ.get("AMASS_TIMEOUT_MINUTES", DEFAULT_TIMEOUT_MINUTES))
        except ValueError:
            value = DEFAULT_TIMEOUT_MINUTES
    return max(1, value)


def fetch_amass(
    domain: str,
    image: str | None = None,
    timeout_minutes: int | None = None,
    runner=subprocess.run,
) -> str:
    """Lance Amass (conteneur Docker) en mode passif et renvoie sa sortie texte brute.

    Aucune option active (-active, -brute, -alts) n'est jamais passée.
    """
    domain = domain.strip().lower().rstrip(".")
    if not DOMAIN_RE.match(domain):
        raise SourceError("domaine invalide pour Amass")

    image = image or os.environ.get("AMASS_DOCKER_IMAGE", DEFAULT_IMAGE)
    if not IMAGE_RE.match(image):
        raise SourceError("nom d'image Docker invalide (AMASS_DOCKER_IMAGE)")

    minutes = _timeout_minutes(timeout_minutes)
    name = f"securmap-amass-{uuid4().hex[:12]}"
    cmd = [
        "docker", "run", "--rm", "--name", name, image,
        "enum", "-d", domain, "-timeout", str(minutes), "-nocolor",
    ]

    try:
        proc = runner(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=(minutes + 2) * 60,  # marge : Amass s'arrête lui-même après `minutes`
        )
    except FileNotFoundError:
        raise SourceError("Docker introuvable : installer et lancer Docker Desktop")
    except subprocess.TimeoutExpired:
        try:  # arrêter le conteneur, sinon il continuerait en arrière-plan
            runner(["docker", "kill", name], capture_output=True, timeout=30)
        except Exception:
            pass
        raise SourceError(f"Amass a dépassé le délai de {minutes} min")
    except OSError as exc:
        raise SourceError(f"impossible de lancer Docker ({type(exc).__name__})")

    if proc.returncode != 0:
        tail = (proc.stderr or "").strip()[-300:]
        raise SourceError(f"Amass a échoué (code {proc.returncode}) : {tail or 'aucun détail'}")

    return proc.stdout or ""
