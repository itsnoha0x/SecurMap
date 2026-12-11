# Architecture

## Style : monolithe modulaire

Un seul backend Python, organisé en modules métier. Les modules échangent des **objets
Pydantic** par appels Python internes (jamais par HTTP entre eux). Les tâches longues ou
planifiées tournent dans des workers Celery.

```
Local CLI
   -> orchestration.run_scan(...)
      -> discovery
      -> service & technology identification
      -> network intelligence (RDAP, BGP, published provider ranges)
      -> consolidated JSON result

Future integration points: FastAPI, Celery workers, Security Analysis, Neo4j.
```

## Flux d'une exécution

1. La commande locale crée un `Target` autorisé et un `scan_id`.
2. `run_scan(...)` appelle `discover(...)` pour collecter les assets et observations.
3. Service & Technology Identification interroge Shodan InternetDB et ajoute ses
   observations rapportées aux mêmes assets.
4. Network Intelligence enrichit les mêmes IP préalablement découvertes avec des
   observations RDAP, BGP et de plages d'infrastructure publiées. Il ne crée aucun asset.
5. L'orchestrateur fusionne les observations et écrit un résultat JSON consolidé.
6. FastAPI, les workers Celery, Security Analysis et la persistance Neo4j restent des
   extensions futures ; aucun de ces éléments n'est appelé par la commande locale.

## Principes

- Passif uniquement (voir `SECURITY.md`).
- Une source indisponible donne un scan `partial`, jamais un plantage.
- Une absence dans une source n'est jamais une preuve de disparition.
- Une correspondance CVE passive reste `potential` ou `unverified`.
- Provenance et fraîcheur conservées : `source`, `observed_at`, `collected_at`.

## Interfaces Python entre modules

| Fonction | Responsable | Entrée -> sortie |
|---|---|---|
| `discover(target, sources, scan_id)` | Membre 1 | Target -> `DiscoveryResult` (assets, observations, statut) |
| `discover_assets(target, sources)` | Membre 1 | Target -> `list[Asset]` |
| `identify_services(assets, scan_id)` | Enrichment | IP assets -> InternetDB observations + per-IP status |
| `enrich_network_intelligence(assets, scan_id)` | Enrichment | IP assets -> RDAP/BGP/provider-range observations + per-source/IP status |
| `run_scan(target, sources)` | Orchestration | Target -> consolidated `ScanResult` |
| `enrich_assets()`, `correlate_vulnerabilities()` | Membre 2 | observations -> `list[Finding]` |
| `compare_snapshots()` | Membre 2 | états -> `list[ChangeEvent]` |
| `generate_alerts()` | Membre 2 | findings + events -> `list[Alert]` |
| `upsert_assets()`, `store_*()` | Membre 3 | objets -> résultat de persistance |
| `get_attack_graph()` | Membre 3 | filtres -> nœuds et arêtes |
