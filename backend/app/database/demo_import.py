"""Import clearly synthetic dashboard fixtures into Neo4j."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from uuid import UUID
from dotenv import load_dotenv

from app.database import neo4j_store
from app.schemas.alert import Alert
from app.schemas.asset import Asset
from app.schemas.change_event import ChangeEvent
from app.schemas.enums import ScanStatus
from app.schemas.finding import Finding
from app.schemas.observation import Observation
from app.schemas.scan import Scan
from app.schemas.target import Target

load_dotenv(override=False)


def import_fixture(path: Path | str) -> UUID:
    """Validate shared schema payloads, then persist the demo set idempotently."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    target = Target.model_validate(data["target"])
    scan = Scan.model_validate(data["scan"])
    if scan.scan_id != UUID(data["scan"]["scan_id"]):
        raise ValueError("Fixture scan id is invalid")
    assets = [Asset.model_validate(row) for row in data["assets"]]
    observations = [Observation.model_validate(row) for row in data["observations"]]
    findings = [Finding.model_validate(row) for row in data["findings"]]
    events = [ChangeEvent.model_validate(row) for row in data["change_events"]]
    alerts = [Alert.model_validate(row) for row in data["alerts"]]

    neo4j_store.save_target(target, enabled=False)
    neo4j_store.create_scan(scan, target_id=target.target_id)
    canonical = neo4j_store._upsert_assets(assets)
    for item in observations:
        if str(item.asset_id) in canonical:
            item = item.model_copy(update={"asset_id": UUID(canonical[str(item.asset_id)])})
        neo4j_store._upsert_rows("Observation", "observation_id", [item])
    neo4j_store.store_dns_relationships(observations)
    neo4j_store._upsert_rows("Finding", "finding_id", findings, canonical)
    neo4j_store._upsert_rows("ChangeEvent", "event_id", events, canonical)
    neo4j_store._upsert_rows("Alert", "alert_id", alerts, canonical)
    return scan.scan_id


if __name__ == "__main__":
    fixture_path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).parents[2] / "fixtures" / "synthetic_demo.json"
    neo4j_store.initialize()
    print(f"Imported synthetic demo scan {import_fixture(fixture_path)}")
    neo4j_store.close_driver()
