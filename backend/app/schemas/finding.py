from datetime import datetime
from uuid import UUID, uuid4

from pydantic import Field

from app.schemas.common import BaseSchema, Source
from app.schemas.enums import FindingStatus, Severity


class VulnerabilityInfo(BaseSchema):
    cve_id: str = Field(pattern=r"^CVE-\d{4}-\d{4,}$")
    cvss_score: float | None = Field(default=None, ge=0, le=10)
    affected_product: str | None = None
    affected_version: str | None = None


class Finding(BaseSchema):
    """Résultat d'analyse. Une correspondance CVE passive reste potential/unverified."""

    finding_id: UUID = Field(default_factory=uuid4)
    scan_id: UUID
    asset_id: UUID
    finding_type: str
    title: str
    severity: Severity
    status: FindingStatus = FindingStatus.potential
    vulnerability: VulnerabilityInfo | None = None
    source: Source
    first_detected_at: datetime
    last_detected_at: datetime
