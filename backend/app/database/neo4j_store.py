"""Neo4j persistence for shared SecurMap schemas and scan results."""

from __future__ import annotations

from datetime import datetime, timezone
from functools import lru_cache
import json
import os
from pathlib import Path
from typing import Any, Iterable
from uuid import UUID

from neo4j import GraphDatabase

from app.schemas.asset import Asset
from app.schemas.common import Source
from app.schemas.enums import FindingStatus, ScanStatus, Severity
from app.schemas.finding import Finding, VulnerabilityInfo
from app.schemas.observation import Observation
from app.schemas.scan import Scan
from app.schemas.target import Target


@lru_cache(maxsize=1)
def _driver():
    uri = os.getenv("NEO4J_URI", "bolt://localhost:7687")
    user = os.getenv("NEO4J_USER", "neo4j")
    password = os.getenv("NEO4J_PASSWORD", "")
    if not password:
        raise RuntimeError("Configure NEO4J_PASSWORD before using Neo4j")
    return GraphDatabase.driver(uri, auth=(user, password))


def close_driver() -> None:
    if _driver.cache_info().currsize:
        _driver().close()
        _driver.cache_clear()


def initialize() -> None:
    """Create uniqueness constraints required for idempotent writes."""
    statements = [
        "CREATE CONSTRAINT organization_id IF NOT EXISTS FOR (n:Organization) REQUIRE n.organization_id IS UNIQUE",
        "CREATE CONSTRAINT target_id IF NOT EXISTS FOR (n:Target) REQUIRE n.target_id IS UNIQUE",
        "CREATE CONSTRAINT scan_id IF NOT EXISTS FOR (n:Scan) REQUIRE n.scan_id IS UNIQUE",
        "CREATE CONSTRAINT asset_id IF NOT EXISTS FOR (n:Asset) REQUIRE n.asset_id IS UNIQUE",
        "CREATE CONSTRAINT observation_id IF NOT EXISTS FOR (n:Observation) REQUIRE n.observation_id IS UNIQUE",
        "CREATE CONSTRAINT finding_id IF NOT EXISTS FOR (n:Finding) REQUIRE n.finding_id IS UNIQUE",
        "CREATE CONSTRAINT event_id IF NOT EXISTS FOR (n:ChangeEvent) REQUIRE n.event_id IS UNIQUE",
        "CREATE CONSTRAINT alert_id IF NOT EXISTS FOR (n:Alert) REQUIRE n.alert_id IS UNIQUE",
    ]
    with _driver().session() as session:
        for statement in statements:
            session.run(statement).consume()


def _json(model: Any) -> str:
    payload = model.model_dump(mode="json") if hasattr(model, "model_dump") else model
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":"))


def _decode(row: dict | None) -> dict | None:
    return json.loads(row["data_json"]) if row else None


def save_target(target: Target, *, enabled: bool | None = None) -> Target:
    payload = _json(target)
    with _driver().session() as session:
        session.run(
            """MERGE (o:Organization {organization_id: $organization_id})
               ON CREATE SET o.name = $name, o.created_at = $now
               MERGE (t:Target {target_id: $target_id})
               ON CREATE SET t.enabled = coalesce($enabled, true)
               SET t.organization_id = $organization_id, t.name = $name,
                   t.authorized_domains = $domains, t.data_json = $data_json,
                   t.updated_at = $now,
                   t.enabled = CASE WHEN $enabled IS NULL THEN t.enabled ELSE $enabled END
               MERGE (o)-[:HAS_TARGET]->(t)""",
            organization_id=str(target.organization_id), target_id=str(target.target_id),
            name=target.name, domains=target.authorized_domains,
            enabled=enabled, data_json=payload, now=datetime.now(timezone.utc).isoformat(),
        ).consume()
    return target


def get_target(target_id: UUID) -> Target:
    with _driver().session() as session:
        row = session.run(
            "MATCH (t:Target {target_id: $target_id}) RETURN t.data_json AS data_json",
            target_id=str(target_id),
        ).single()
    data = _decode(row)
    if not data:
        raise LookupError(f"Target {target_id} was not found")
    return Target.model_validate(data)


def list_targets(*, enabled: bool | None = None, limit: int = 100, offset: int = 0) -> list[dict]:
    where = "WHERE t.enabled = $enabled" if enabled is not None else ""
    with _driver().session() as session:
        rows = session.run(
            f"MATCH (t:Target) {where} RETURN t.data_json AS data_json, t.enabled AS enabled "
            "ORDER BY t.name SKIP $offset LIMIT $limit",
            enabled=enabled, offset=offset, limit=limit,
        )
        return [{**json.loads(row["data_json"]), "enabled": row["enabled"]} for row in rows]


def get_enabled_targets() -> list[Target]:
    with _driver().session() as session:
        rows = session.run("MATCH (t:Target {enabled: true}) RETURN t.data_json AS data_json ORDER BY t.name")
        return [Target.model_validate(json.loads(row["data_json"])) for row in rows]


def set_target_enabled(target_id: UUID, enabled: bool) -> bool:
    with _driver().session() as session:
        result = session.run(
            "MATCH (t:Target {target_id: $target_id}) SET t.enabled = $enabled RETURN t.target_id AS id",
            target_id=str(target_id), enabled=enabled,
        ).single()
    return result is not None


def is_target_enabled(target_id: UUID) -> bool:
    with _driver().session() as session:
        row = session.run("MATCH (t:Target {target_id: $id}) RETURN t.enabled AS enabled",
                          id=str(target_id)).single()
    return bool(row and row["enabled"])


def create_scan(scan: Scan, *, target_id: UUID, task_id: str | None = None) -> Scan:
    with _driver().session() as session:
        session.run(
            """MATCH (t:Target {target_id: $target_id})
               MERGE (s:Scan {scan_id: $scan_id})
               SET s.organization_id = $organization_id, s.target_id = $target_id,
                   s.scan_type = $scan_type, s.status = $status, s.sources = $sources,
                   s.started_at = $started_at, s.completed_at = $completed_at,
                   s.statistics_json = $statistics_json, s.data_json = $data_json,
                   s.task_id = coalesce($task_id, s.task_id)
               MERGE (t)-[:HAS_SCAN]->(s)""",
            target_id=str(target_id), scan_id=str(scan.scan_id),
            organization_id=str(scan.organization_id), scan_type=scan.scan_type,
            status=scan.status.value, sources=scan.sources,
            started_at=scan.started_at.isoformat() if scan.started_at else None,
            completed_at=scan.completed_at.isoformat() if scan.completed_at else None,
            statistics_json=json.dumps(scan.statistics), data_json=_json(scan), task_id=task_id,
        ).consume()
    return scan


def attach_task(scan_id: UUID, task_id: str) -> None:
    with _driver().session() as session:
        session.run("MATCH (s:Scan {scan_id: $id}) SET s.task_id = $task_id", id=str(scan_id), task_id=task_id).consume()


def update_scan_status(scan_id: UUID, status: str, *, started_at: datetime | None = None,
                       completed_at: datetime | None = None, error: str | None = None) -> None:
    with _driver().session() as session:
        row = session.run(
            "MATCH (s:Scan {scan_id: $id}) RETURN s.data_json AS data_json", id=str(scan_id)
        ).single()
        if not row:
            return
        data = json.loads(row["data_json"])
        data["status"] = status
        if started_at:
            data["started_at"] = started_at.isoformat()
        if completed_at:
            data["completed_at"] = completed_at.isoformat()
        if error:
            data.setdefault("statistics", {})["error"] = error
        session.run(
            """MATCH (s:Scan {scan_id: $id}) SET s.status = $status,
               s.started_at = $started_at, s.completed_at = $completed_at,
               s.data_json = $data_json""",
            id=str(scan_id), status=status,
            started_at=data.get("started_at"), completed_at=data.get("completed_at"),
            data_json=json.dumps(data),
        ).consume()


def _upsert_assets(assets: Iterable[Asset]) -> dict[str, str]:
    canonical: dict[str, str] = {}
    stored_assets: list[Asset] = []
    with _driver().session() as session:
        for asset in assets:
            row = session.run(
                """MERGE (a:Asset {organization_id: $organization_id,
                                   asset_type: $asset_type, normalized_value: $normalized_value})
                   ON CREATE SET a.asset_id = $asset_id, a.first_seen = $first_seen
                   SET a.value = $value, a.last_seen = $last_seen, a.data_json = $data_json
                   RETURN a.asset_id AS asset_id, a.first_seen AS first_seen""",
                organization_id=str(asset.organization_id), asset_type=asset.asset_type.value,
                normalized_value=asset.value.casefold().rstrip(".") if asset.asset_type.value in {"domain", "subdomain"} else asset.value,
                asset_id=str(asset.asset_id), value=asset.value,
                first_seen=asset.first_seen.isoformat(), last_seen=asset.last_seen.isoformat(),
                data_json=_json(asset),
            ).single()
            canonical[str(asset.asset_id)] = row["asset_id"]
            stored_asset = asset.model_copy(update={
                "asset_id": UUID(row["asset_id"]),
                "first_seen": datetime.fromisoformat(row["first_seen"]),
            })
            stored_assets.append(stored_asset)
            session.run(
                "MATCH (o:Organization {organization_id: $organization_id}), (a:Asset {asset_id: $asset_id}) "
                "MERGE (o)-[:HAS_ASSET]->(a)", organization_id=str(asset.organization_id),
                asset_id=row["asset_id"],
            ).consume()
    with _driver().session() as session:
        for asset in stored_assets:
            parent_id = canonical.get(str(asset.parent_asset_id), str(asset.parent_asset_id)) if asset.parent_asset_id else None
            stored_asset = asset.model_copy(update={"parent_asset_id": UUID(parent_id) if parent_id else None})
            session.run("MATCH (a:Asset {asset_id: $id}) SET a.data_json = $data_json",
                        id=str(stored_asset.asset_id), data_json=_json(stored_asset)).consume()
            if parent_id:
                session.run(
                    "MATCH (p:Asset {asset_id: $parent}), (a:Asset {asset_id: $asset}) MERGE (p)-[:PARENT_OF]->(a)",
                    parent=parent_id, asset=str(stored_asset.asset_id),
                ).consume()
    return canonical


def _upsert_rows(label: str, id_field: str, rows: Iterable[Any], canonical: dict[str, str] | None = None) -> None:
    if label not in {"Observation", "Finding", "ChangeEvent", "Alert"}:
        raise ValueError("Unsupported graph label")
    canonical = canonical or {}
    with _driver().session() as session:
        for item in rows:
            payload = item.model_dump(mode="json") if hasattr(item, "model_dump") else dict(item)
            for key in ("asset_id", "parent_asset_id"):
                if payload.get(key) in canonical:
                    payload[key] = canonical[payload[key]]
            identifier = str(payload[id_field])
            asset_id = payload.get("asset_id")
            scan_id = payload.get("scan_id")
            session.run(
                f"MERGE (n:{label} {{{id_field}: $id}}) SET n.data_json = $data_json, "
                "n.scan_id = $scan_id, n.organization_id = $organization_id, "
                "n.status = $status, n.severity = $severity, n.asset_type = $asset_type",
                id=identifier, data_json=json.dumps(payload, ensure_ascii=False),
                scan_id=scan_id, organization_id=payload.get("organization_id"),
                status=payload.get("status"), severity=payload.get("severity"),
                asset_type=payload.get("asset_type"),
            ).consume()
            if asset_id:
                if label == "Observation":
                    session.run(
                        "MATCH (a:Asset {asset_id: $asset_id}), (n:Observation {observation_id: $id}) "
                        "MERGE (a)-[:HAS_OBSERVATION]->(n)", id=identifier, asset_id=asset_id,
                    ).consume()
                else:
                    relationship = "AFFECTS" if label == "Finding" else "CONCERNS"
                    session.run(
                        f"MATCH (n:{label} {{{id_field}: $id}}), (a:Asset {{asset_id: $asset_id}}) "
                        f"MERGE (n)-[:{relationship}]->(a)", id=identifier, asset_id=asset_id,
                    ).consume()
            cause_id = payload.get("finding_id")
            cause_label = "Finding"
            cause_rel = "ABOUT_FINDING"
            if not cause_id:
                cause_id = payload.get("event_id")
                cause_label, cause_rel = "ChangeEvent", "ABOUT_EVENT"
            if label == "Alert" and cause_id:
                cause_field = "finding_id" if cause_label == "Finding" else "event_id"
                session.run(
                    f"MATCH (a:Alert {{alert_id: $alert_id}}), (c:{cause_label} {{{cause_field}: $cause_id}}) "
                    f"MERGE (a)-[:{cause_rel}]->(c)", alert_id=identifier, cause_id=cause_id,
                ).consume()
                session.run(
                    f"MATCH (s:Scan)-[:HAS_RESULT]->(c:{cause_label} {{{cause_field}: $cause_id}}), "
                    "(a:Alert {alert_id: $alert_id}) MERGE (s)-[:HAS_RESULT]->(a)",
                    cause_id=cause_id, alert_id=identifier,
                ).consume()
            if scan_id:
                session.run(
                    f"MATCH (s:Scan {{scan_id: $scan_id}}), (n:{label} {{{id_field}: $id}}) "
                    "MERGE (s)-[:HAS_RESULT]->(n)", scan_id=scan_id, id=identifier,
                ).consume()


def store_dns_relationships(observations: Iterable[Observation]) -> None:
    """Link a domain asset to IP assets when a passive DNS observation provides them."""
    with _driver().session() as session:
        for observation in observations:
            if observation.observation_type != "dns_record":
                continue
            values = observation.data.get("resolves_to", [])
            for value in ([values] if isinstance(values, str) else (values or [])):
                session.run(
                    "MATCH (d:Asset {asset_id: $domain_id}), (ip:Asset {value: $ip}) "
                    "MERGE (d)-[:RESOLVES_TO]->(ip)",
                    domain_id=str(observation.asset_id), ip=str(value),
                ).consume()


def store_findings(rows: Iterable[dict], canonical: dict[str, str] | None = None) -> None:
    """Adapt analysis output to the team's shared Finding contract and keep source details."""
    normalized: list[Finding] = []
    details: dict[str, dict] = {}
    now = datetime.now(timezone.utc)
    for row in rows:
        cve_id = str(row.get("cve_id") or "")
        score = row.get("cvss_score")
        severity_value = str(row.get("cvss_severity") or "").casefold()
        if severity_value not in {value.value for value in Severity}:
            score = float(score or 0)
            severity_value = ("critical" if score >= 9 else "high" if score >= 7 else
                              "medium" if score >= 4 else "low" if score > 0 else "info")
        detected_at = row.get("assessed_at") or now.isoformat()
        finding = Finding(
            finding_id=UUID(str(row["finding_id"])), scan_id=UUID(str(row["scan_id"])),
            asset_id=UUID(str(row["asset_id"])), finding_type="cve_association",
            title=f"Potential {cve_id} association",
            severity=Severity(severity_value), status=FindingStatus.potential,
            vulnerability=VulnerabilityInfo(
                cve_id=cve_id, cvss_score=score,
                affected_product=row.get("product"), affected_version=row.get("observed_version"),
            ),
            source=Source(name="NVD", source_type="vulnerability_database",
                          reference=f"https://nvd.nist.gov/vuln/detail/{cve_id}"),
            first_detected_at=detected_at, last_detected_at=detected_at,
        )
        normalized.append(finding)
        details[str(finding.finding_id)] = dict(row)
    _upsert_rows("Finding", "finding_id", normalized, canonical)
    with _driver().session() as session:
        for finding_id, payload in details.items():
            session.run("MATCH (f:Finding {finding_id: $id}) SET f.assessment_json = $details",
                        id=finding_id, details=json.dumps(payload, ensure_ascii=False)).consume()


def persist_scan_result(result: Any, *, output_dir: Path | str | None = None) -> None:
    """Store the existing pipeline output; this function does not run scan logic."""
    target = result.target
    save_target(target)
    scan = Scan(
        scan_id=result.scan_id, organization_id=target.organization_id,
        scan_type="passive_discovery", status=ScanStatus(result.status),
        sources=sorted({str(source).split("@", 1)[0]
                        for source in result.stages.get("discovery").details.get("sources_succeeded", [])})
                if result.stages.get("discovery") else [],
        started_at=result.started_at, completed_at=result.completed_at,
        statistics={**result.statistics, "stages": {
            name: {"status": stage.status, "details": stage.details, "errors": stage.errors}
            for name, stage in result.stages.items()
        }},
    )
    create_scan(scan, target_id=target.target_id)
    canonical = _upsert_assets(result.assets)
    with _driver().session() as session:
        for asset in result.assets:
            stored_id = canonical[str(asset.asset_id)]
            if asset.parent_asset_id:
                parent_id = canonical.get(str(asset.parent_asset_id), str(asset.parent_asset_id))
                session.run(
                    "MATCH (p:Asset {asset_id: $parent}), (a:Asset {asset_id: $asset}) MERGE (p)-[:PARENT_OF]->(a)",
                    parent=parent_id, asset=stored_id,
                ).consume()
            session.run(
                "MATCH (s:Scan {scan_id: $scan_id}), (a:Asset {asset_id: $asset_id}) MERGE (s)-[:DISCOVERED]->(a)",
                scan_id=str(result.scan_id), asset_id=stored_id,
            ).consume()
    observations = [item.model_copy(update={"asset_id": UUID(canonical.get(str(item.asset_id), str(item.asset_id)))}) for item in result.observations]
    _upsert_rows("Observation", "observation_id", observations)
    store_dns_relationships(observations)
    store_findings(result.vulnerability_assessment.findings if result.vulnerability_assessment else [], canonical)
    output_dir = Path(output_dir or os.getenv("SECURMAP_OUTPUT_DIR", "output")) / str(result.scan_id)
    for filename, label, field in (("delta_detection.json", "ChangeEvent", "event_id"), ("alerts.json", "Alert", "alert_id")):
        path = output_dir / filename
        if path.exists():
            rows = json.loads(path.read_text(encoding="utf-8")).get("events" if label == "ChangeEvent" else "alerts", [])
            _upsert_rows(label, field, rows, canonical)


def list_records(label: str, *, organization_id: UUID | None = None, scan_id: UUID | None = None,
                severity: str | None = None, status: str | None = None,
                asset_type: str | None = None, limit: int = 100, offset: int = 0) -> list[dict]:
    allowed = {"Asset", "Observation", "Finding", "Alert", "ChangeEvent", "Scan"}
    if label not in allowed:
        raise ValueError("Unsupported graph label")
    clauses = []
    params: dict[str, Any] = {"limit": limit, "offset": offset}
    if organization_id:
        clauses.append("n.organization_id = $organization_id")
        params["organization_id"] = str(organization_id)
    if scan_id and label == "Scan":
        clauses.append("n.scan_id = $scan_id")
        params["scan_id"] = str(scan_id)
    if severity:
        clauses.append("n.severity = $severity")
        params["severity"] = severity
    if status:
        clauses.append("n.status = $status")
        params["status"] = status
    if asset_type:
        clauses.append("n.asset_type = $asset_type")
        params["asset_type"] = asset_type
    where = "WHERE " + " AND ".join(clauses) if clauses else ""
    with _driver().session() as session:
        relation_match = "MATCH (s:Scan)-[:DISCOVERED]->(n)" if scan_id and label == "Asset" else "MATCH (s:Scan)-[:HAS_RESULT]->(n)" if scan_id and label not in {"Scan", "Asset"} else f"MATCH (n:{label})"
        if scan_id and label in {"Asset", "Observation", "Finding", "Alert", "ChangeEvent"}:
            clauses.append("s.scan_id = $scan_id")
            params["scan_id"] = str(scan_id)
            where = "WHERE " + " AND ".join(clauses) if clauses else ""
        rows = session.run(
            f"{relation_match} {where} RETURN n.data_json AS data_json "
            "ORDER BY n.scan_id DESC SKIP $offset LIMIT $limit", **params,
        )
        return [json.loads(row["data_json"]) for row in rows]


def get_scan(scan_id: UUID) -> dict | None:
    with _driver().session() as session:
        row = session.run(
            "MATCH (s:Scan {scan_id: $id}) RETURN s.data_json AS data_json, s.task_id AS task_id, s.target_id AS target_id",
            id=str(scan_id),
        ).single()
    if not row:
        return None
    return {**json.loads(row["data_json"]), "target_id": row["target_id"], "task_id": row["task_id"]}


def list_scans(*, target_id: UUID | None = None, limit: int = 100, offset: int = 0) -> list[dict]:
    where = "WHERE s.target_id = $target_id" if target_id else ""
    with _driver().session() as session:
        rows = session.run(
            f"MATCH (s:Scan) {where} RETURN s.data_json AS data_json, s.target_id AS target_id ORDER BY s.started_at DESC SKIP $offset LIMIT $limit",
            target_id=str(target_id) if target_id else None, offset=offset, limit=limit,
        )
        return [{**json.loads(row["data_json"]), "target_id": row["target_id"]} for row in rows]


def get_scan_results(scan_id: UUID) -> dict:
    return {key: list_records(label, scan_id=scan_id, limit=500)
            for key, label in (("assets", "Asset"), ("observations", "Observation"),
                               ("findings", "Finding"), ("changes", "ChangeEvent"), ("alerts", "Alert"))}


def get_asset(asset_id: UUID) -> dict | None:
    with _driver().session() as session:
        rows = list(session.run(
            "MATCH (a:Asset {asset_id: $id}) OPTIONAL MATCH (a)-[r]-(b) "
            "RETURN a.data_json AS data_json, type(r) AS relationship, "
            "labels(b) AS labels, properties(b) AS properties",
            id=str(asset_id),
        ))
    if not rows:
        return None
    data = json.loads(rows[0]["data_json"])
    relationships = []
    id_names = {"Organization": "organization_id", "Target": "target_id", "Scan": "scan_id",
                "Asset": "asset_id", "Observation": "observation_id", "Finding": "finding_id",
                "ChangeEvent": "event_id", "Alert": "alert_id"}
    for row in rows:
        props, labels = row["properties"] or {}, row["labels"] or []
        if not props:
            continue
        linked_id = next((props.get(id_names[label]) for label in labels
                          if label in id_names and props.get(id_names[label])), None)
        if linked_id:
            linked_data = json.loads(props.get("data_json") or "{}")
            relationships.append({"type": row["relationship"], "node": {"id": linked_id, **linked_data}})
    data["relationships"] = relationships
    return data


def acknowledge_alert(alert_id: UUID, status: str) -> bool:
    with _driver().session() as session:
        row = session.run("MATCH (a:Alert {alert_id: $id}) RETURN a.data_json AS data_json", id=str(alert_id)).single()
        if not row:
            return False
        data = json.loads(row["data_json"])
        data["status"] = status
        session.run("MATCH (a:Alert {alert_id: $id}) SET a.status = $status, a.data_json = $data",
                    id=str(alert_id), status=status, data=json.dumps(data)).consume()
    return True


def get_attack_graph(*, organization_id: UUID | None = None, limit: int = 300) -> dict:
    where = "WHERE a.organization_id = $organization_id" if organization_id else ""
    with _driver().session() as session:
        rows = session.run(
            f"MATCH (a:Asset) {where} OPTIONAL MATCH (a)-[r]-(b) "
            "RETURN a.asset_id AS source_id, a.data_json AS source_data, "
            "type(r) AS rel_type, labels(b) AS target_labels, properties(b) AS target_props LIMIT $limit",
            organization_id=str(organization_id) if organization_id else None, limit=limit,
        )
        nodes: dict[str, dict] = {}
        edges: dict[str, dict] = {}
        for row in rows:
            source_id = row["source_id"]
            source_data = json.loads(row["source_data"] or "{}")
            nodes[source_id] = {"data": {"id": source_id, "label": source_data.get("value", source_id), **source_data}}
            target_props = row["target_props"] or {}
            if target_props:
                target_labels = row["target_labels"] or []
                id_names = {"Organization": "organization_id", "Target": "target_id", "Scan": "scan_id",
                            "Asset": "asset_id", "Observation": "observation_id", "Finding": "finding_id",
                            "ChangeEvent": "event_id", "Alert": "alert_id"}
                target_id = next((target_props.get(id_names[label]) for label in target_labels
                                  if label in id_names and target_props.get(id_names[label])), None)
                if target_id:
                    target_data = json.loads(target_props.get("data_json") or "{}")
                    target_label = target_data.get("name") or target_data.get("value") or target_data.get("title") or target_props.get("status") or target_labels[0]
                    nodes[target_id] = {"data": {"id": target_id, "label": target_label, **target_data}}
                    edge_id = f"{source_id}:{row['rel_type']}:{target_id}"
                    edges[edge_id] = {"data": {"id": edge_id, "source": source_id, "target": target_id, "label": row["rel_type"]}}
        return {"nodes": list(nodes.values()), "edges": list(edges.values())}
