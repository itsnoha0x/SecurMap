from uuid import UUID, uuid4

from pydantic import Field

from app.schemas.common import BaseSchema


class Target(BaseSchema):
    """An authorised target for EASM discovery."""

    target_id: UUID = Field(default_factory=uuid4)
    organization_id: UUID
    name: str
    authorized_domains: list[str] = Field(min_length=1)