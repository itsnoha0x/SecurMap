from datetime import datetime
from uuid import UUID, uuid4

from pydantic import Field

from app.schemas.common import BaseSchema
from app.schemas.enums import ScanStatus


class Scan(BaseSchema):
    scan_id: UUID = Field(default_factory=uuid4)
    organization_id: UUID
    scan_type: str
    status: ScanStatus = ScanStatus.pending
    sources: list[str] = Field(default_factory=list)
    started_at: datetime | None = None
    completed_at: datetime | None = None
    statistics: dict = Field(default_factory=dict)
