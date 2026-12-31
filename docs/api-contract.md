# Contrat d'API

Préfixe obligatoire : `/api/v1`. Documentation interactive : `/docs`.

| Route | Rôle | Responsable |
|---|---|---|
| `POST /targets` | ajouter une cible et ses domaines autorisés pour la découverte | Membre 3 |
| `GET /targets` | lister les cibles | Membre 3 |
| `GET /targets/{target_id}` | consulter une cible | Membre 3 |
| `PATCH /targets/{target_id}/enabled` | activer / désactiver une cible | Membre 3 |
| `POST /scans` | créer un scan, mettre `execute_scan` en file (202) | Membre 2 + 3 |
| `GET /scans/{scan_id}` | statut, étapes, progression | Membre 2 + 3 |
| `GET /scans/{scan_id}/results` | résultats d'une exécution | Membre 2 + 3 |
| `GET /assets` | lister / filtrer les assets | Membre 1 + 3 |
| `GET /assets/{asset_id}` | détail d'un asset et ses relations | Membre 1 + 3 |
| `GET /findings` | findings (filtre sévérité, statut) | Membre 2 + 3 |
| `GET /alerts` | alertes | Membre 2 + 3 |
| `PATCH /alerts/{alert_id}` | modifier le statut d'une alerte | Membre 3 |
| `GET /changes` | événements de changement | Membre 2 + 3 |
| `GET /graph` | nœuds et arêtes pour Cytoscape.js | Membre 3 |

## Conventions

- JSON `snake_case`, dates ISO 8601 UTC, UUID.
- Codes : 200 lecture, 201 création synchrone, 202 tâche acceptée, 400 requête invalide, 404 absent, 422 validation Pydantic, 500 erreur serveur.
- Listes paginées : `limit` et `offset`. Filtres : `organization_id`, `scan_id`, `severity`, `status`, `asset_type`.
- Erreur uniforme : `{"detail": "...", "error_code": "..."}`.
- `POST /scans` : clé d'idempotence si le temps le permet.
- Les routes de chaque domaine sont écrites par le membre concerné (`backend/app/api/routes/`) ;
  le Membre 3 maintient l'application centrale et l'intégration.

## Exemples

`POST /api/v1/scans` -> `202 Accepted`
```json
{"target_id": "550e8400-e29b-41d4-a716-446655440101",
 "sources": ["crt_sh", "shodan"]}
```
```json
{"scan_id": "550e8400-e29b-41d4-a716-446655440102", "task_id": "<celery-task-id>", "status": "pending"}
```

`GET /api/v1/scans/{scan_id}`
```json
{"scan_id": "550e8400-e29b-41d4-a716-446655440002", "status": "running",
 "progress": {"discovery": "completed", "persistence": "completed",
              "vulnerability_correlation": "running", "delta_detection": "pending"}}
```
