from datetime import datetime, timezone
from uuid import uuid4

import pytest
from pydantic import ValidationError

from app.schemas.asset import Asset, AssetType
from app.schemas.common import Source
from app.schemas.observation import Observation


def test_asset_and_observation_valid():
    now = datetime(2026, 11, 26, 22, 0, tzinfo=timezone.utc)
    asset = Asset(
        organization_id=uuid4(),
        asset_type=AssetType.subdomain,
        value="api.example.com",
        first_seen=now,
        last_seen=now,
    )
    obs = Observation(
        scan_id=uuid4(),
        asset_id=asset.asset_id,
        source=Source(name="crt_sh", source_type="certificate_transparency"),
        observation_type="certificate_name",
        data={"name_value": "api.example.com"},
        confidence=0.9,
        collected_at=now,
    )
    assert obs.asset_id == asset.asset_id


def test_unknown_field_is_rejected():
    now = datetime.now(timezone.utc)
    with pytest.raises(ValidationError):
        Asset(
            organization_id=uuid4(),
            asset_type="subdomain",
            value="x.example.com",
            first_seen=now,
            last_seen=now,
            champ_invente="oups",
        )
