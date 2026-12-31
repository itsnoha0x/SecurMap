# Architecture

## Style : monolithe modulaire

Un seul backend Python, organisé en modules métier. Les modules échangent des **objets
Pydantic** par appels Python internes (jamais par HTTP entre eux). Les tâches longues ou
planifiées tournent dans des workers Celery.

```
React dashboard -> FastAPI -> Neo4j
                      |
                      +-> Redis queue -> Celery worker -> existing scan automation
Celery Beat -> enabled Neo4j targets -> existing scheduled-scan task
```

## Flux d'une exécution

1. L'utilisateur crée une cible autorisée depuis le dashboard ; FastAPI la stocke dans Neo4j.
2. Le dashboard demande un scan ; FastAPI crée le `Scan` en statut `pending` et met l'identifiant de cible et de scan en file Celery.
3. `execute_scan` recharge la cible autorisée, puis appelle l'automatisation existante.
4. `run_scan(...)` appelle `discover(...)` pour collecter les assets et observations.
5. Service & Technology Identification interroge Shodan InternetDB et ajoute ses
   observations rapportées aux mêmes assets.
6. Network Intelligence enrichit les mêmes IP préalablement découvertes avec des
   observations RDAP, BGP et de plages d'infrastructure publiées. Il ne crée aucun asset.
7. L'automatisation existante compare l'historique et calcule findings, changements et alertes ; le worker stocke ces résultats et le graphe dans Neo4j.
8. Le dashboard lit le statut et les résultats via FastAPI.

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
| `neo4j_store.persist_scan_result()` | Membre 3 | résultat d'orchestration -> nœuds et relations Neo4j |
| `get_attack_graph()` | Membre 3 | filtres -> nœuds et arêtes |
