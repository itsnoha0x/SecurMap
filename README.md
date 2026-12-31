# SecurMap

SecurMap is an External Attack Surface Management (EASM) learning project. It gathers public information about
explicitly authorized domains, links the discovered assets, and displays them in a dashboard. Collection is passive:
the application does not directly probe or exploit target systems.

## Team responsibilities

| Member | Area | Folder |
|---|---|---|
| 1 | Passive asset discovery | `backend/app/discovery/` |
| 2 | Vulnerability assessment, change detection, alerts, automation | `backend/app/analysis/`, `backend/app/orchestration/`, `backend/app/tasks/` |
| 3 | Neo4j persistence, central API, dashboard, Docker integration | `backend/app/database/`, `backend/app/main.py`, `frontend/` |

Member 3 integrates the existing scan pipeline and does not reimplement discovery or security analysis.

## Start the application with Docker

1. Install Docker Desktop and start it.
2. Copy `.env.example` to `.env` and set a local Neo4j password.
3. From the repository root, run:

   ```bash
   docker compose up --build
   ```

4. Open the dashboard at `http://localhost:5173` and API documentation at `http://localhost:8000/docs`.

To import the clearly marked synthetic dashboard dataset while Docker Compose is running:

```bash
docker compose exec backend python -m app.database.demo_import
```

The fixture lives in `backend/fixtures/synthetic_demo.json`. Its results are fictional and are labelled as synthetic.
It does not run a scan or contact any domain.

## Run the backend locally

```powershell
Copy-Item .env.example .env
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r backend/requirements.txt
cd backend
uvicorn app.main:app --reload
```

Neo4j and Redis must be running. The React dashboard can be started separately from `frontend` with `npm install`
and `npm run dev`.

## Project structure

```text
backend/app/schemas/       Shared Pydantic contracts
backend/app/discovery/     Passive sources (Member 1)
backend/app/analysis/      Analysis modules (Member 2)
backend/app/orchestration/ Existing scan pipeline (Member 2)
backend/app/tasks/         Existing Celery tasks and schedule
backend/app/database/     Neo4j persistence (Member 3)
backend/app/main.py        FastAPI application (Member 3)
backend/fixtures/          Clearly labelled synthetic demo data
frontend/src/              React dashboard (Member 3)
docs/                      Architecture, contracts and setup
docker-compose.yml         Local services
```

Do not change shared schemas without agreement from all three team members. Never commit `.env` or API keys.
