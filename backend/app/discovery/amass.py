import ipaddress
import re
from collections import defaultdict
from datetime import datetime, timezone
from typing import NamedTuple
from uuid import UUID

from app.schemas.asset import Asset, AssetType
from app.schemas.common import Source
from app.schemas.observation import Observation

SOURCE = Source(
    name="amass",
    source_type="passive_enumeration",
    reference="https://github.com/owasp-amass/amass",
)
# Format réel d'Amass v4.2.0 :  "<gauche> (<Type>) --> <relation> --> <droite> (<Type>)"
ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
LINE_RE = re.compile(
    r"^(?P<left>.+?) \((?P<ltype>\w+)\) --> (?P<rel>\w+) --> (?P<right>.+?) \((?P<rtype>\w+)\)$"
)

RECORD_TYPES = {"a_record": "A", "aaaa_record": "AAAA"}


class Edge(NamedTuple):
    left: str
    ltype: str
    rel: str
    right: str
    rtype: str


def parse_amass_output(text: str) -> list[Edge]:
    """Extrait les relations de la sortie texte. Les lignes inconnues sont ignorées."""
    edges = []
    for line in text.splitlines():
        line = ANSI_RE.sub("", line).strip()
        m = LINE_RE.match(line)
        if m:
            edges.append(Edge(m["left"], m["ltype"], m["rel"], m["right"], m["rtype"]))
    return edges


def _ip(value: str) -> str | None:
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def normalize_amass(
    text: str,
    root_domain: str,
    organization_id: UUID,
    scan_id: UUID,
    collected_at: datetime | None = None,
) -> tuple[list[Asset], list[Observation]]:
    collected_at = collected_at or datetime.now(timezone.utc)
    root = root_domain.lower().strip().rstrip(".")
    edges = list(dict.fromkeys(parse_amass_output(text)))  # dédoublonne en gardant l'ordre

    def in_root(name: str) -> bool:
        return name == root or name.endswith("." + root)

    # Informations réseau : IP -> bloc -> ASN -> organisation(s)
    ip_netblock: dict[str, str] = {}
    netblock_asn: dict[str, str] = {}
    asn_orgs: dict[str, set[str]] = defaultdict(set)
    for e in edges:
        if e.rel == "contains" and e.ltype == "Netblock" and e.rtype == "IPAddress":
            ip = _ip(e.right)
            if ip:
                ip_netblock[ip] = e.left
        elif e.rel == "announces" and e.ltype == "ASN" and e.rtype == "Netblock":
            netblock_asn[e.right] = e.left
        elif e.rel == "managed_by" and e.ltype == "ASN" and e.rtype == "RIROrganization":
            asn_orgs[e.left].add(e.right)

    assets: dict[tuple, Asset] = {}

    def get_asset(asset_type: AssetType, value: str, parent: Asset | None = None) -> Asset:
        key = (asset_type, value)
        if key not in assets:
            assets[key] = Asset(
                organization_id=organization_id,
                asset_type=asset_type,
                value=value,
                parent_asset_id=parent.asset_id if parent else None,
                first_seen=collected_at,
                last_seen=collected_at,
            )
        return assets[key]

    root_asset = get_asset(AssetType.domain, root)
    observations: list[Observation] = []

    def observe(asset: Asset, obs_type: str, data: dict):
        observations.append(
            Observation(
                scan_id=scan_id,
                asset_id=asset.asset_id,
                source=SOURCE,
                observation_type=obs_type,
                data=data,
                observed_at=None,  # Amass ne fournit pas de date par ligne
                collected_at=collected_at,
            )
        )

    def name_asset(name: str) -> Asset:
        if name == root:
            return root_asset
        return get_asset(AssetType.subdomain, name, root_asset)

    for e in edges:
        if e.ltype != "FQDN":
            continue
        left = e.left.lower().rstrip(".")
        if not in_root(left):
            continue  # ex. les serveurs DNS du fournisseur : hors du domaine cible

        if e.rel in RECORD_TYPES and e.rtype == "IPAddress":
            ip = _ip(e.right)
            if ip is None:
                continue
            n = name_asset(left)
            get_asset(AssetType.ip_address, ip)
            observe(n, "dns_record", {"record_type": RECORD_TYPES[e.rel], "resolves_to": ip})
        elif e.rel == "ns_record" and e.rtype == "FQDN":
            observe(
                name_asset(left),
                "dns_record",
                {"record_type": "NS", "value": e.right.lower().rstrip(".")},
            )

    # Contexte réseau, uniquement pour les IP rattachées à un nom du domaine cible
    for (asset_type, value), ip_asset in list(assets.items()):
        if asset_type != AssetType.ip_address or value not in ip_netblock:
            continue
        netblock = ip_netblock[value]
        asn = netblock_asn.get(netblock)
        observe(
            ip_asset,
            "network_info",
            {
                "netblock": netblock,
                "asn": asn,
                "organizations": sorted(asn_orgs.get(asn, [])) if asn else [],
            },
        )

    return list(assets.values()), observations
