# Module Database (Membre 3)

`neo4j_store.py` implements the Neo4j adapter used by FastAPI and Celery. It stores the existing shared Pydantic
objects as JSON payloads on graph nodes, alongside indexed properties used for filtering. The adapter creates
uniqueness constraints at API startup and uses `MERGE` for repeatable writes.

Targets are linked to organizations; assets to organizations and scans; observations to assets; findings, changes,
and alerts to their related assets and scans. A `dns_record` observation with `data.resolves_to` also creates a
`RESOLVES_TO` link when discovered assets exist for those addresses.

The target `enabled` flag is stored on the Neo4j Target node separately from the shared `Target` schema. The Celery
target loaders default to `get_target` and `get_enabled_targets` from this module. Deployments may override them with
`SECURMAP_TARGET_LOADER` and `SECURMAP_ENABLED_TARGETS_LOADER` import paths.

The existing vulnerability assessor emits a richer internal dictionary than the team's shared `Finding` contract.
`store_findings` maps its CVE, score, product, version, and status into the shared `Finding`/`VulnerabilityInfo`
schemas before persistence. The assessor's original JSON is retained in a separate Neo4j `assessment_json` property;
the standard findings API returns only the shared contract.

## Synthetic dashboard data

From the `backend` directory, run:

```bash
python -m app.database.demo_import
```

This imports `backend/fixtures/synthetic_demo.json`. Every record is fictional and labelled `synthetic_demo`; the
example IP is reserved for documentation. This command does not run discovery or contact the example target.
