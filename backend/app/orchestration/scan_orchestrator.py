"""Run the currently implemented Discovery and enrichment stages in order."""

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import argparse
import json
from pathlib import Path
from typing import Any, Callable
from uuid import UUID, uuid4

from app.discovery.service import DEFAULT_FETCHERS, DiscoveryResult, discover
from app.enrichment.service_identification.service import (
    ServiceIdentificationResult,
    identify_services,
)
from app.enrichment.network_intelligence.service import (
    NetworkIntelligenceResult,
    enrich_network_intelligence,
)
from app.schemas.asset import Asset, AssetType
from app.schemas.observation import Observation
from app.schemas.target import Target
from app.analysis.attribution.service import attribute_assets
from app.analysis.attribution.service import AttributionRun
from app.analysis.vulnerability_assessment.service import AssessmentResult, assess_vulnerabilities

StageRunner = Callable[..., Any]


def _observation_dict(observation: Observation) -> dict:
    """Serialize observations while omitting optional fields that were not supplied."""
    payload = observation.model_dump(mode="json")
    if observation.confidence is None:
        payload.pop("confidence", None)
    return payload


@dataclass
class StageResult:
    status: str
    details: dict = field(default_factory=dict)
    errors: dict[str, str] = field(default_factory=dict)


@dataclass
class ScanResult:
    scan_id: UUID
    target: Target
    status: str
    assets: list[Asset]
    observations: list[Observation]
    stages: dict[str, StageResult]
    failures: dict[str, dict[str, str]]
    statistics: dict[str, int]
    started_at: datetime
    completed_at: datetime
    attribution: AttributionRun | None = None
    vulnerability_assessment: AssessmentResult | None = None

    def to_dict(self) -> dict:
        """Return JSON-safe data while keeping the shared schema instances intact."""
        return {
            "scan_id": str(self.scan_id),
            "target": self.target.model_dump(mode="json"),
            "status": self.status,
            "assets": [asset.model_dump(mode="json") for asset in self.assets],
            "observations": [_observation_dict(observation) for observation in self.observations],
            "stages": {name: asdict(stage) for name, stage in self.stages.items()},
            "failures": self.failures,
            "statistics": self.statistics,
            "started_at": self.started_at.isoformat(),
            "completed_at": self.completed_at.isoformat(),
            "attribution": self.attribution.model_dump(mode="json") if self.attribution else None,
            "vulnerability_assessment": self.vulnerability_assessment.to_dict() if self.vulnerability_assessment else None,
        }


def _unique_observations(observations: list[Observation]) -> list[Observation]:
    """Drop duplicate evidence within a scan, ignoring generated IDs/collection time."""
    unique: list[Observation] = []
    seen: set[str] = set()
    for observation in observations:
        payload = observation.model_dump(mode="json", exclude={"observation_id", "collected_at"})
        key = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        if key in seen:
            continue
        seen.add(key)
        unique.append(observation)
    return unique


def _overall_status(stages: dict[str, StageResult], has_results: bool) -> str:
    discovery = stages["discovery"].status
    if discovery == "failed" and not has_results:
        return "failed"
    if any(stage.status in {"partial", "failed"} for stage in stages.values()):
        return "partial"
    return "completed"


def run_scan(
    target: Target,
    sources: list[str] | None = None,
    *,
    scan_id: UUID | None = None,
    discovery_runner: StageRunner | None = None,
    service_identifier: StageRunner | None = None,
    network_intelligence: StageRunner | None = None,
    vulnerability_assessor: StageRunner | None = None,
) -> ScanResult:
    """Execute Discovery, Service Identification, then Network Intelligence synchronously.

    Stage dependencies are injectable to support deterministic offline tests and
    future API/worker callers. The function neither persists data nor mutates the
    target, assets, or observations returned by Discovery.
    """
    scan_id = scan_id or uuid4()
    sources = list(DEFAULT_FETCHERS) if sources is None else list(sources)
    discovery_runner = discovery_runner or discover
    service_identifier = service_identifier or identify_services
    network_intelligence = network_intelligence or enrich_network_intelligence
    vulnerability_assessor = vulnerability_assessor or assess_vulnerabilities
    started_at = datetime.now(timezone.utc)

    discovery_result: DiscoveryResult | None = None
    assets: list[Asset] = []
    observations: list[Observation] = []
    stages: dict[str, StageResult] = {}
    failures: dict[str, dict[str, str]] = {}

    try:
        discovery_result = discovery_runner(target, sources, scan_id)
        assets = list(discovery_result.assets)
        observations = list(discovery_result.observations)
        discovery_errors = dict(discovery_result.sources_failed)
        stages["discovery"] = StageResult(
            status=discovery_result.status,
            details={
                "sources_succeeded": list(discovery_result.sources_succeeded),
                "assets": len(assets),
                "observations": len(observations),
            },
            errors=discovery_errors,
        )
        if discovery_errors:
            failures["discovery_sources"] = discovery_errors
    except Exception as exc:
        error = f"{type(exc).__name__}: {exc}"
        stages["discovery"] = StageResult("failed", errors={"discovery": error})
        failures["discovery"] = {"discovery": error}

    ip_assets = [asset for asset in assets if asset.asset_type == AssetType.ip_address]
    if not ip_assets:
        stages["service_identification"] = StageResult(
            "skipped", details={"reason": "No discovered IP assets", "observations": 0}
        )
    else:
        try:
            service_result: ServiceIdentificationResult = service_identifier(ip_assets, scan_id)
            before_count = len(_unique_observations(observations))
            observations = _unique_observations(observations + list(service_result.observations))
            new_observations = max(0, len(observations) - before_count)
            service_errors = dict(service_result.ips_failed)
            stages["service_identification"] = StageResult(
                status=service_result.status,
                details={
                    "ips_succeeded": list(service_result.ips_succeeded),
                    "ips_empty": list(service_result.ips_empty),
                    "observations": new_observations,
                },
                errors=service_errors,
            )
            if service_errors:
                failures["service_identification"] = service_errors
        except Exception as exc:
            error = f"{type(exc).__name__}: {exc}"
            stages["service_identification"] = StageResult(
                "failed", details={"ip_assets": len(ip_assets)}, errors={"service_identification": error}
            )
            failures["service_identification"] = {"service_identification": error}

    if not ip_assets:
        stages["network_intelligence"] = StageResult(
            "skipped", details={"reason": "No discovered IP assets", "observations": 0}
        )
    else:
        try:
            network_result: NetworkIntelligenceResult = network_intelligence(ip_assets, scan_id)
            before_count = len(_unique_observations(observations))
            observations = _unique_observations(observations + list(network_result.observations))
            new_observations = max(0, len(observations) - before_count)
            source_errors = dict(network_result.sources_failed)
            stages["network_intelligence"] = StageResult(
                status=network_result.status,
                details={
                    "sources_succeeded": dict(network_result.sources_succeeded),
                    "sources_empty": dict(network_result.sources_empty),
                    "observations": new_observations,
                },
                errors=source_errors,
            )
            if source_errors:
                failures["network_intelligence"] = source_errors
        except Exception as exc:
            error = f"{type(exc).__name__}: {exc}"
            stages["network_intelligence"] = StageResult(
                "failed", details={"ip_assets": len(ip_assets)}, errors={"network_intelligence": error}
            )
            failures["network_intelligence"] = {"network_intelligence": error}

    observations = _unique_observations(observations)
    attribution = attribute_assets(target, assets, observations)
    try:
        vulnerability_assessment = vulnerability_assessor(assets, observations, attribution, scan_id)
        va_errors = [{"source": row.get("source", "intelligence"), "error": row.get("error", "source error")}
                     for row in vulnerability_assessment.errors]
        stages["vulnerability_assessment"] = StageResult(
            vulnerability_assessment.status,
            details=vulnerability_assessment.summary,
            errors={f"{error['source']}_{index}": error["error"] for index, error in enumerate(va_errors)},
        )
        if va_errors:
            failures["vulnerability_assessment"] = {f"{error['source']}_{index}": error["error"] for index, error in enumerate(va_errors)}
    except Exception as exc:
        error = f"{type(exc).__name__}: {exc}"
        vulnerability_assessment = None
        stages["vulnerability_assessment"] = StageResult("failed", errors={"assessment": error})
        failures["vulnerability_assessment"] = {"assessment": error}
    status = _overall_status(stages, bool(assets or observations))
    completed_at = datetime.now(timezone.utc)
    statistics = {
        "assets": len(assets),
        "ip_assets": len(ip_assets),
        "observations": len(observations),
        "discovery_sources_succeeded": len(stages["discovery"].details.get("sources_succeeded", [])),
        "discovery_sources_failed": len(stages["discovery"].errors),
        "service_identification_observations": stages["service_identification"].details.get("observations", 0),
        "network_intelligence_observations": stages["network_intelligence"].details.get("observations", 0),
    }
    return ScanResult(
        scan_id=scan_id,
        target=target,
        status=status,
        assets=assets,
        observations=observations,
        stages=stages,
        failures=failures,
        statistics=statistics,
        started_at=started_at,
        completed_at=completed_at,
        attribution=attribution,
        vulnerability_assessment=vulnerability_assessment,
    )


def save_scan_result(result: ScanResult, output_dir: Path | str) -> Path:
    output_path = Path(output_dir)
    scan_dir = output_path / str(result.scan_id)
    scan_dir.mkdir(parents=True, exist_ok=True)
    discovery_observations = [o for o in result.observations if o.source.name in {"crt_sh", "shodan", "amass"}]
    enrichment_observations = [o for o in result.observations if o not in discovery_observations]
    attribution = result.attribution or attribute_assets(result.target, result.assets, result.observations)
    files = {
        "discovery.json": {"scan_id": str(result.scan_id), "assets": [a.model_dump(mode="json") for a in result.assets], "observations": [_observation_dict(o) for o in discovery_observations], "stage": asdict(result.stages["discovery"])},
        "enrichment.json": {"scan_id": str(result.scan_id), "observations": [_observation_dict(o) for o in enrichment_observations], "stages": {k: asdict(result.stages[k]) for k in ("service_identification", "network_intelligence")}},
        "relationships.json": {"scan_id": str(result.scan_id), "relationships": [r.model_dump(mode="json") for r in attribution.relationships]},
        "attribution.json": {"scan_id": str(result.scan_id), "results": [a.model_dump(mode="json") for a in attribution.results]},
        "scan_summary.json": result.to_dict(),
    }
    if result.vulnerability_assessment is not None:
        files["vulnerability_assessment.json"] = result.vulnerability_assessment.to_dict()
    for filename, payload in files.items():
        (scan_dir / filename).write_text(json.dumps(payload, indent=2), encoding="utf-8")
    # Compatibility artifact for existing consumers; canonical outputs are in the scan folder.
    legacy = output_path / f"scan_{result.scan_id}.json"
    legacy.write_text(json.dumps(result.to_dict(), indent=2), encoding="utf-8")
    return legacy


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run SecurMap discovery and enrichment locally")
    parser.add_argument("domain", help="explicitly authorized domain to scan")
    parser.add_argument(
        "--sources",
        nargs="+",
        choices=sorted(DEFAULT_FETCHERS),
        default=None,
        help="Discovery sources (default: all configured sources)",
    )
    parser.add_argument(
        "--output-dir",
        default=str(Path(__file__).resolve().parents[2] / "output"),
        help="directory for the consolidated JSON result",
    )
    args = parser.parse_args(argv)
    target = Target(
        organization_id=uuid4(),
        name=args.domain,
        authorized_domains=[args.domain],
    )
    result = run_scan(target, args.sources)
    output_path = save_scan_result(result, args.output_dir)
    print(f"Scan {result.scan_id}: {result.status}; {len(result.assets)} assets, "
          f"{len(result.observations)} observations -> {output_path}")
    return 0 if result.status == "completed" else (2 if result.status == "partial" else 1)


if __name__ == "__main__":
    raise SystemExit(main())
