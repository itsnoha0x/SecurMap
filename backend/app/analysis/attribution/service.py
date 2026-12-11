"""Explainable, passive attribution of existing scan assets."""

from datetime import datetime, timezone
from ipaddress import ip_address
from urllib.parse import urlsplit
from uuid import UUID

from pydantic import Field

from app.schemas.asset import Asset, AssetType
from app.schemas.common import BaseSchema
from app.schemas.observation import Observation
from app.schemas.target import Target


class AttributionResult(BaseSchema):
    asset_id: UUID
    target_association: str
    infrastructure_attribution: str
    vulnerability_assessment_eligibility: str
    provider: str | None = None
    provider_category: str | None = None
    reasoning: str
    evidence_ids: list[UUID] = Field(default_factory=list)
    assessed_at: datetime


class Relationship(BaseSchema):
    source_asset_id: UUID
    relationship_type: str
    target_asset_id: UUID
    evidence_ids: list[UUID] = Field(default_factory=list)


class AttributionRun(BaseSchema):
    results: list[AttributionResult]
    relationships: list[Relationship]


def _host(value: str) -> str:
    raw = value.strip().lower().rstrip(".")
    if "://" in raw:
        raw = urlsplit(raw).hostname or ""
    return raw.encode("idna").decode("ascii")


def attribute_assets(
    target: Target,
    assets: list[Asset],
    observations: list[Observation],
    *,
    organization_controlled_asset_ids: set[UUID] | None = None,
    pending_review_asset_ids: set[UUID] | None = None,
    assessed_at: datetime | None = None,
) -> AttributionRun:
    """Attribute known assets using existing evidence and explicit trusted overrides.

    Authorized domains and observed parent/DNS links establish target association.
    Eligibility is based on attribution evidence and trusted overrides, never
    association alone. Ownership requires the separate trusted asset ID allowlist.
    """
    assessed_at = assessed_at or datetime.now(timezone.utc)
    controlled = organization_controlled_asset_ids or set()
    pending = pending_review_asset_ids or set()
    by_id = {asset.asset_id: asset for asset in assets}
    valid_observations = [o for o in observations if o.asset_id in by_id]
    evidence_by_asset: dict[UUID, list[Observation]] = {asset_id: [] for asset_id in by_id}
    for observation in valid_observations:
        evidence_by_asset[observation.asset_id].append(observation)

    edge_support: dict[tuple[UUID, str, UUID], set[UUID]] = {}

    def add_edge(source: UUID, kind: str, dest: UUID, evidence: UUID | None = None):
        if source in by_id and dest in by_id:
            edge_support.setdefault((source, kind, dest), set())
            if evidence:
                edge_support[(source, kind, dest)].add(evidence)

    for asset in assets:
        if asset.parent_asset_id:
            add_edge(asset.parent_asset_id, "PARENT_OF", asset.asset_id)
    ip_ids = {asset.value: asset.asset_id for asset in assets if asset.asset_type == AssetType.ip_address}
    for observation in valid_observations:
        if observation.observation_type != "dns_record" or observation.data.get("record_type") not in {"A", "AAAA"}:
            continue
        value = observation.data.get("resolves_to")
        try:
            normalized = str(ip_address(value)) if isinstance(value, str) else None
        except ValueError:
            normalized = None
        source = by_id[observation.asset_id]
        if normalized in ip_ids and source.asset_type in {AssetType.domain, AssetType.subdomain}:
            add_edge(source.asset_id, "RESOLVES_TO", ip_ids[normalized], observation.observation_id)

    relationships = [Relationship(source_asset_id=s, relationship_type=k, target_asset_id=d,
                                  evidence_ids=sorted(evidence, key=str))
                     for (s, k, d), evidence in sorted(edge_support.items(), key=lambda row: (str(row[0][0]), row[0][1], str(row[0][2])))]
    parents: dict[UUID, set[UUID]] = {}
    dns_targets: dict[UUID, set[UUID]] = {}
    for relation in relationships:
        if relation.relationship_type == "PARENT_OF":
            parents.setdefault(relation.target_asset_id, set()).add(relation.source_asset_id)
        else:
            dns_targets.setdefault(relation.source_asset_id, set()).add(relation.target_asset_id)

    associated: set[UUID] = set()
    authorized_domains = set()
    for value in target.authorized_domains:
        try:
            authorized_domains.add(_host(value))
        except (UnicodeError, ValueError):
            continue
    for asset in assets:
        if asset.asset_type in {AssetType.domain, AssetType.subdomain}:
            try:
                if _host(asset.value) in authorized_domains:
                    associated.add(asset.asset_id)
            except (UnicodeError, ValueError):
                pass
    changed = True
    while changed:
        changed = False
        for child, parent_ids in parents.items():
            if parent_ids & associated and child not in associated:
                associated.add(child)
                changed = True
        for domain_id, ip_asset_ids in dns_targets.items():
            if domain_id in associated:
                before = len(associated)
                associated.update(ip_asset_ids)
                changed |= len(associated) != before

    provider_categories = {"cloudflare": "cdn", "fastly": "cdn"}
    results = []
    for asset in assets:
        evidence = evidence_by_asset[asset.asset_id]
        evidence_ids = {o.observation_id for o in evidence}
        reasons = []
        if asset.asset_id in associated:
            association = "associated"
            reasons.append("Connected to a configured target domain through its identity or recorded relationships.")
        else:
            association = "not_established"
            reasons.append("No validated relationship to a configured target domain was established.")
        provider_obs = [o for o in evidence if o.observation_type == "provider_range_match"]
        providers = sorted({str(o.data["provider"]) for o in provider_obs if isinstance(o.data.get("provider"), str)})
        provider = ", ".join(providers) if providers else None
        category = provider_categories.get(providers[0].lower()) if providers else None
        if providers:
            infrastructure = "third_party"
            reasons.append("A published provider range matches this IP; this indicates shared provider infrastructure, not customer ownership.")
            evidence_ids.update(o.observation_id for o in provider_obs)
        elif asset.asset_id in controlled:
            infrastructure = "organization_associated"
            reasons.append("Explicit trusted configuration marks this asset as organisation-controlled.")
        else:
            infrastructure = "unknown"
            reasons.append("Registration and routing evidence alone cannot establish organisational control.")
        if infrastructure == "third_party":
            eligibility = "excluded"
            reasons.append("Third-party infrastructure is excluded from automatic vulnerability assessment.")
        elif asset.asset_id in pending:
            eligibility = "review_required"
            reasons.append("Asset is explicitly pending manual review.")
        elif infrastructure == "organization_associated":
            eligibility = "eligible"
            reasons.append("Asset has explicit trusted organisation-control evidence.")
        else:
            eligibility = "review_required"
            reasons.append("Available attribution evidence does not independently establish ownership/control.")
        results.append(AttributionResult(
            asset_id=asset.asset_id, target_association=association,
            infrastructure_attribution=infrastructure,
            vulnerability_assessment_eligibility=eligibility, provider=provider,
            provider_category=category, reasoning=" ".join(reasons),
            evidence_ids=sorted(evidence_ids, key=str), assessed_at=assessed_at,
        ))
    return AttributionRun(results=results, relationships=relationships)
