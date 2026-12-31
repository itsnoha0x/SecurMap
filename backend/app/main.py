"""FastAPI application for the SecurMap platform layer."""

from contextlib import asynccontextmanager
from uuid import UUID, uuid4

from celery.result import AsyncResult
from fastapi import FastAPI, HTTPException, Query, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from app.database import neo4j_store
from app.schemas.enums import AlertStatus, ScanStatus
from app.schemas.scan import Scan
from app.schemas.target import Target
from app.tasks.celery_app import celery_app
from app.tasks.scan_tasks import execute_scan


class TargetCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=200)
    authorized_domains: list[str] = Field(min_length=1)
    enabled: bool = True


class ScanCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    target_id: UUID
    sources: list[str] | None = Field(default=None, min_length=1)


class EnabledUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool


class AlertStatusUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: AlertStatus


@asynccontextmanager
async def lifespan(_: FastAPI):
    neo4j_store.initialize()
    yield
    neo4j_store.close_driver()


app = FastAPI(title="SecurMap API", version="1.0.0", openapi_url="/openapi.json", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_credentials=False,
    allow_methods=["GET", "POST", "PATCH", "OPTIONS"],
    allow_headers=["Content-Type"],
)


@app.exception_handler(HTTPException)
async def http_error_handler(_, exc: HTTPException):
    content = exc.detail if isinstance(exc.detail, dict) and "error_code" in exc.detail else {"detail": exc.detail}
    return JSONResponse(status_code=exc.status_code, content=content, headers=exc.headers)


def _page(limit: int, offset: int) -> tuple[int, int]:
    if limit < 1 or limit > 500 or offset < 0:
        raise HTTPException(status_code=400, detail={"detail": "limit must be 1..500 and offset >= 0", "error_code": "invalid_pagination"})
    return limit, offset


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/api/v1/targets", status_code=status.HTTP_201_CREATED)
def create_target(body: TargetCreate):
    target = Target(organization_id=uuid4(), name=body.name, authorized_domains=body.authorized_domains)
    try:
        neo4j_store.save_target(target, enabled=body.enabled)
    except Exception as exc:
        raise HTTPException(503, detail={"detail": str(exc), "error_code": "target_persistence_failed"}) from exc
    return {**target.model_dump(mode="json"), "enabled": body.enabled}


@app.get("/api/v1/targets")
def list_targets(enabled: bool | None = None, limit: int = 100, offset: int = 0):
    limit, offset = _page(limit, offset)
    return {"items": neo4j_store.list_targets(enabled=enabled, limit=limit, offset=offset), "limit": limit, "offset": offset}


@app.get("/api/v1/targets/{target_id}")
def get_target(target_id: UUID):
    try:
        target = neo4j_store.get_target(target_id)
    except LookupError as exc:
        raise HTTPException(404, detail={"detail": "Target not found", "error_code": "target_not_found"}) from exc
    return {**target.model_dump(mode="json"), "enabled": neo4j_store.is_target_enabled(target_id)}


@app.patch("/api/v1/targets/{target_id}/enabled")
def update_target_enabled(target_id: UUID, body: EnabledUpdate):
    if not neo4j_store.set_target_enabled(target_id, body.enabled):
        raise HTTPException(404, detail={"detail": "Target not found", "error_code": "target_not_found"})
    return {"target_id": str(target_id), "enabled": body.enabled}


@app.post("/api/v1/scans", status_code=status.HTTP_202_ACCEPTED)
def start_scan(body: ScanCreate, response: Response):
    try:
        target = neo4j_store.get_target(body.target_id)
    except LookupError as exc:
        raise HTTPException(404, detail={"detail": "Target not found", "error_code": "target_not_found"}) from exc
    if not neo4j_store.is_target_enabled(target.target_id):
        raise HTTPException(409, detail={"detail": "Target is disabled", "error_code": "target_disabled"})
    scan = Scan(organization_id=target.organization_id, scan_type="passive_discovery", status=ScanStatus.pending,
                sources=body.sources or [])
    try:
        neo4j_store.create_scan(scan, target_id=target.target_id)
        task = execute_scan.apply_async(args=[str(target.target_id), str(scan.scan_id), body.sources])
        neo4j_store.attach_task(scan.scan_id, task.id)
    except Exception as exc:
        neo4j_store.update_scan_status(scan.scan_id, "failed", error=f"{type(exc).__name__}: {exc}")
        raise HTTPException(503, detail={"detail": "Could not queue scan", "error_code": "scan_queue_failed"}) from exc
    response.headers["Location"] = f"/api/v1/scans/{scan.scan_id}"
    return {"scan_id": str(scan.scan_id), "task_id": task.id, "status": scan.status.value}


@app.get("/api/v1/scans")
def scans(target_id: UUID | None = None, limit: int = 100, offset: int = 0):
    limit, offset = _page(limit, offset)
    items = neo4j_store.list_scans(target_id=target_id, limit=limit, offset=offset)
    return {"items": items, "limit": limit, "offset": offset}


@app.get("/api/v1/scans/{scan_id}")
def scan_status(scan_id: UUID):
    scan = neo4j_store.get_scan(scan_id)
    if not scan:
        raise HTTPException(404, detail={"detail": "Scan not found", "error_code": "scan_not_found"})
    task_id = scan.pop("task_id", None)
    if task_id:
        try:
            result = AsyncResult(task_id, app=celery_app)
            scan["task_status"] = result.state.lower()
            if scan["status"] == ScanStatus.pending.value and result.state in {"STARTED", "PROGRESS"}:
                scan["status"] = ScanStatus.running.value
        except Exception:
            scan["task_status"] = "unavailable"
    scan["progress"] = scan.get("statistics", {}).get("stages", {})
    return scan


@app.get("/api/v1/scans/{scan_id}/results")
def scan_results(scan_id: UUID):
    if not neo4j_store.get_scan(scan_id):
        raise HTTPException(404, detail={"detail": "Scan not found", "error_code": "scan_not_found"})
    return neo4j_store.get_scan_results(scan_id)


@app.get("/api/v1/assets")
def assets(organization_id: UUID | None = None, scan_id: UUID | None = None,
           asset_type: str | None = None, limit: int = 100, offset: int = 0):
    limit, offset = _page(limit, offset)
    return {"items": neo4j_store.list_records("Asset", organization_id=organization_id,
        scan_id=scan_id, asset_type=asset_type, limit=limit, offset=offset), "limit": limit, "offset": offset}


@app.get("/api/v1/assets/{asset_id}")
def asset_detail(asset_id: UUID):
    data = neo4j_store.get_asset(asset_id)
    if not data:
        raise HTTPException(404, detail={"detail": "Asset not found", "error_code": "asset_not_found"})
    return data


@app.get("/api/v1/findings")
def findings(scan_id: UUID | None = None, severity: str | None = None, status_filter: str | None = Query(None, alias="status"),
             limit: int = 100, offset: int = 0):
    limit, offset = _page(limit, offset)
    return {"items": neo4j_store.list_records("Finding", scan_id=scan_id, severity=severity,
        status=status_filter, limit=limit, offset=offset), "limit": limit, "offset": offset}


@app.get("/api/v1/alerts")
def alerts(status_filter: str | None = Query(None, alias="status"), severity: str | None = None,
           limit: int = 100, offset: int = 0):
    limit, offset = _page(limit, offset)
    return {"items": neo4j_store.list_records("Alert", severity=severity,
        status=status_filter, limit=limit, offset=offset), "limit": limit, "offset": offset}


@app.patch("/api/v1/alerts/{alert_id}")
def update_alert(alert_id: UUID, body: AlertStatusUpdate):
    if not neo4j_store.acknowledge_alert(alert_id, body.status.value):
        raise HTTPException(404, detail={"detail": "Alert not found", "error_code": "alert_not_found"})
    return {"alert_id": str(alert_id), "status": body.status.value}


@app.get("/api/v1/changes")
def changes(scan_id: UUID | None = None, severity: str | None = None,
            limit: int = 100, offset: int = 0):
    limit, offset = _page(limit, offset)
    return {"items": neo4j_store.list_records("ChangeEvent", scan_id=scan_id,
        severity=severity, limit=limit, offset=offset), "limit": limit, "offset": offset}


@app.get("/api/v1/graph")
def graph(organization_id: UUID | None = None, limit: int = Query(300, ge=1, le=1000)):
    return neo4j_store.get_attack_graph(organization_id=organization_id, limit=limit)
