# Local Scan Orchestrator

`run_scan(target, sources)` coordinates the currently implemented synchronous stages:

1. Discovery gathers assets and source observations.
2. Service & Technology Identification adds Shodan InternetDB observations for discovered IPs.
3. Network Intelligence adds RDAP registration, RIPEstat BGP, and published provider
   range observations for those same discovered IPs.

The result retains Discovery assets, combines and deduplicates observations, and reports
per-stage outcomes plus source/IP errors. Both enrichment stages run independently; a
source or IP failure does not stop the other enrichments or discard earlier results.
Network prefixes and provider ranges remain evidence attached to the existing IP and
never create new assets. This module does not run Security Analysis or persist to Neo4j.
Registration, ASN, and provider matches describe reported network evidence and do not
establish organisational ownership.

Run a local scan from the `backend` directory:

```bash
python -m app.orchestration.scan_orchestrator example.com
```

Choose Discovery sources explicitly with:

```bash
python -m app.orchestration.scan_orchestrator example.com --sources crt_sh amass
```

If omitted, all registered Discovery sources are selected. The Shodan DNS connector
loads `SHODAN_API_KEY` from the project `.env` file or process environment;
InternetDB does not require it. The result is written to
`backend/output/scan_<scan_id>.json` by default. Override the destination with
`--output-dir PATH`.

Each scan writes canonical artifacts under `backend/output/<scan_id>/`:
`discovery.json`, `enrichment.json`, `relationships.json`, `attribution.json`, and
`scan_summary.json`. `save_scan_result` also keeps the legacy
`scan_<scan_id>.json` file at the output root for existing consumers.

Attribution extracts `PARENT_OF` and DNS `RESOLVES_TO` relationships from existing
assets and observations. Authorized domains seed target association, which can then
propagate through those relationships. Network registration and BGP data are context,
not ownership proof. Provider range matches can identify third-party infrastructure.
Vulnerability assessment uses `vulnerability_assessment_eligibility` as its sole
asset gate. Explicit trusted organisation-control evidence can make an asset eligible;
confirmed third-party infrastructure is excluded; unknown or pending cases require
review. Target association alone never establishes ownership. Attribution performs no
external requests and creates no assets.

The CLI generates a local organization UUID for the Target contract. This is a
standalone development path, not a tenant-aware API. Only run it for domains that are
explicitly authorized for discovery.
