from datetime import datetime
from uuid import UUID, uuid4

from pydantic import Field

from app.schemas.common import BaseSchema, Source


class Observation(BaseSchema):
    observation_id: UUID = Field(default_factory=uuid4)
    scan_id: UUID
    asset_id: UUID
    source: Source
    observation_type: str
    data: dict
    confidence: float | None = Field(default=None, ge=0, le=1)
    observed_at: datetime | None = None   # date donnée par la source (si fournie)
    collected_at: datetime                # date où SecurMap a récupéré l'info
