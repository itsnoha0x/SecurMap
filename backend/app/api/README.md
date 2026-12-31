# API FastAPI

The central application is `backend/app/main.py`, with `/api/v1` routes documented at `/docs`.
It handles target management, scan queueing/status/history, assets, findings, alerts, changes, and the Cytoscape graph.
Scan requests call the existing Celery `execute_scan` task; scan business logic stays in the existing automation modules.

Routes can be split into `routes/` modules as the team integration grows. The shared contract is in `docs/api-contract.md`.
