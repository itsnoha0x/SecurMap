"""Compare successive SecurMap scan results."""

from app.analysis.delta_detection.service import DeltaDetectionResult, compare_scans, save_delta_result

__all__ = ["DeltaDetectionResult", "compare_scans", "save_delta_result"]
