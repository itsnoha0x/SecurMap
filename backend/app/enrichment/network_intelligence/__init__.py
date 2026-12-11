"""Passive registration, routing, and provider-range intelligence."""

from app.enrichment.network_intelligence.service import (
    NetworkIntelligenceResult,
    enrich_network_intelligence,
)

__all__ = ["NetworkIntelligenceResult", "enrich_network_intelligence"]
