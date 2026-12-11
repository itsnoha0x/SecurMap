# SecurMap

Plateforme continue d'**External Attack Surface Management (EASM)** : découvrir, relier,
surveiller et visualiser les actifs numériques externes d'une organisation, en
**reconnaissance strictement passive** (aucune connexion directe aux cibles).

- Architecture : monolithe modulaire Python (FastAPI) + traitement asynchrone (Celery/Redis)
- Stockage : Neo4j · Frontend : React + Cytoscape.js · Déploiement local : Docker Compose
- Cahier des charges technique v1.0 (12 novembre 2026)

## Organisation de l'équipe

| Membre | Module | Dossier | Branche |
|---|---|---|---|
| 1 | Asset Discovery & Passive Reconnaissance | `backend/app/discovery/` | `feature/discovery` |
| 2 | Corrélation CVE, monitoring, alertes, tâches Celery | `backend/app/analysis/`, `backend/app/tasks/` | `feature/analysis` |
| 3 | Neo4j, API centrale, frontend, Docker | `backend/app/database/`, `backend/app/api/`, `frontend/` | `feature/platform` |

## Structure

```
backend/app/schemas/    contrats de données communs (ne pas modifier sans accord des 3 membres)
backend/app/discovery/  Membre 1
backend/app/analysis/   Membre 2
backend/app/database/   Membre 3
backend/app/api/routes/ routes FastAPI (une par domaine)
backend/app/tasks/      tâches Celery
backend/tests/
frontend/src/
docs/                   architecture, contrats de données et d'API, installation
```

## Démarrage rapide (backend)

```bash
python -m venv .venv
.venv\Scripts\activate          # Windows  (Linux/Mac : source .venv/bin/activate)
pip install -r backend/requirements.txt
cd backend
python -m pytest -v
```

Copier `.env.example` en `.env` et renseigner les clés (le fichier `.env` n'est jamais committé).
Voir `docs/setup.md`.

## Règles de travail

- Ne jamais committer sur `main` : une branche par membre, puis Pull Request.
- Au moins une relecture d'un autre membre pour tout changement touchant `backend/app/schemas/`.
- Aucun secret dans Git (voir `SECURITY.md`).

## Documentation

- [Architecture](docs/architecture.md)
- [Contrats de données et décisions](docs/data-contract.md)
- [Contrat d'API](docs/api-contract.md)
- [Installation](docs/setup.md)
- [Module Discovery](backend/app/discovery/README.md)
