"""Create and persist alerts from vulnerability findings and change events."""

from app.analysis.alert_engine.service import generate_alerts, save_alerts

__all__ = ["generate_alerts", "save_alerts"]
