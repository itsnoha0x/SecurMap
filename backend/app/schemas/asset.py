from datetime import datetime
from enum import Enum
from uuid import UUID, uuid4

from pydantic import Field

from app.schemas.common import BaseSchema


class AssetType(str, Enum):
    domain = "domain"
    subdomain = "subdomain"
    ip_address = "ip_address"
    service = "service"
    certificate = "certificate"
    technology = "technology"
    cloud_asset = "cloud_asset"


class Asset(BaseSchema):
    asset_id: UUID = Field(default_factory=uuid4)
    organization_id: UUID
    asset_type: AssetType
    value: str
    parent_asset_id: UUID | None = None
    first_seen: datetime
    last_seen: datetime
    metadata: dict = Field(default_factory=dict)
