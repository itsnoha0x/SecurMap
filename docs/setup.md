# Setup and launch

## Recommended: Docker Compose

Requirements: Git and Docker Desktop.

1. Copy `.env.example` to `.env` and change `NEO4J_PASSWORD` to a local password.
2. From the repository root, start the services:

   ```powershell
   docker compose up --build
   ```

3. Open:
   - Dashboard: `http://localhost:5173`
   - API docs: `http://localhost:8000/docs`
   - Neo4j Browser: `http://localhost:7474`

Stop services with `Ctrl+C`; run `docker compose down` to stop and remove containers. The Neo4j database data stays
in its Docker volume. `docker compose down -v` deletes that database volume.

The API and Celery worker use the Neo4j target store by default. `SECURMAP_TARGET_LOADER` and
`SECURMAP_ENABLED_TARGETS_LOADER` are optional import-path overrides in `package.module:function` format.

## Synthetic dashboard fixture

The file `backend/fixtures/synthetic_demo.json` contains fictional, schema-validated demo records. With Docker
Compose running, import it into Neo4j with:

```powershell
docker compose exec backend python -m app.database.demo_import
```

The importer only writes the fixture records to Neo4j. It does not perform discovery or contact any domain.

## Local development without Docker

Requirements: Python 3.11+, Node.js, Neo4j and Redis.

```powershell
Copy-Item .env.example .env
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r backend/requirements.txt
```

Start the API in one terminal:

```powershell
cd backend
uvicorn app.main:app --reload
```

Start Redis and Celery worker/Beat in separate terminals from `backend`:

```powershell
celery -A app.tasks.celery_app:celery_app worker --loglevel=INFO
celery -A app.tasks.celery_app:celery_app beat --loglevel=INFO
```

Start the dashboard from `frontend`:

```powershell
npm install
npm run dev
```

The dashboard uses `http://localhost:8000/api/v1` by default. Set `VITE_API_URL` if the API is elsewhere.

## Troubleshooting

- A missing Neo4j password prevents the API from starting; configure `.env` first.
- A queued scan needs both Redis and a Celery worker.
- A target must be enabled before a manual scan can be queued.
- A scan may return no assets or no findings; the dashboard should display that result as-is.
- Never commit `.env` or source API keys. Use only explicitly authorized target domains.
