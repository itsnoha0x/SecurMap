from datetime import datetime
from typing import Any
from uuid import UUID, uuid4

from pydantic import Field

from app.schemas.common import BaseSchema
from app.schemas.enums import EventType, Severity


class ChangeEvent(BaseSchema):
    """Différence détectée entre des états ou observations comparables."""

    event_id: UUID = Field(default_factory=uuid4)
    scan_id: UUID
    asset_id: UUID
    event_type: EventType
    severity: Severity
    description: str
    previous_value: Any = None
    current_value: Any = None
    detected_at: datetime
