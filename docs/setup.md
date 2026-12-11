# Installation et lancement

## Prérequis

Python 3.11+, Git. Node.js et Docker pour les parties frontend et Docker Compose (Membre 3).

## Backend

```bash
git clone https://github.com/KenzaMadili/SecurMap.git
cd SecurMap
python -m venv .venv
.venv\Scripts\activate            # Windows  (Linux/Mac : source .venv/bin/activate)
pip install -r backend/requirements.txt
cd backend
python -m pytest -v
```

## Configuration

Copier `.env.example` en `.env`, puis renseigner les clés disponibles. Sans `SHODAN_API_KEY`,
la source `shodan` échoue proprement et le scan est `partial`. Ne jamais committer `.env`.

## Workflow Git

1. `git checkout main && git pull`
2. `git checkout feature/<ton-module>` puis `git merge main` pour récupérer les changements communs
3. Petits commits explicites, `git push`
4. Pull Request vers `main` ; relecture d'un autre membre pour tout contrat commun

## Dépannage

- `python` introuvable sous Windows : utiliser `python` (pas `python3`), ou `py`.
- `activate` bloqué dans PowerShell : utiliser CMD, ou `Set-ExecutionPolicy -Scope Process Bypass`.
- Imports `app.*` introuvables : lancer `pytest` depuis le dossier `backend`.

Docker Compose, Neo4j, Celery et frontend : à documenter par le Membre 3.
