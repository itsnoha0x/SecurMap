from datetime import datetime
from uuid import UUID, uuid4

from pydantic import Field, model_validator

from app.schemas.common import BaseSchema
from app.schemas.enums import AlertStatus, Severity


class Alert(BaseSchema):
    """Notification produite à partir d'un finding ou d'un événement."""

    alert_id: UUID = Field(default_factory=uuid4)
    asset_id: UUID
    finding_id: UUID | None = None
    event_id: UUID | None = None
    title: str
    description: str
    severity: Severity
    status: AlertStatus = AlertStatus.new
    created_at: datetime

    @model_validator(mode="after")
    def _needs_a_cause(self):
        if self.finding_id is None and self.event_id is None:
            raise ValueError("une alerte doit référencer un finding_id ou un event_id")
        return self
