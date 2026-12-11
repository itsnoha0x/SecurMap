from pathlib import Path

import pytest
from pydantic import ValidationError

from app.schemas.asset import Asset
from app.schemas.observation import Observation

EXAMPLES = Path(__file__).parent.parent / "app" / "discovery" / "examples"


def test_asset_example_is_valid():
    asset = Asset.model_validate_json((EXAMPLES / "asset.json").read_text(encoding="utf-8"))
    assert asset.value == "api.example.com"


def test_observation_example_is_valid():
    obs = Observation.model_validate_json((EXAMPLES / "observation.json").read_text(encoding="utf-8"))
    assert obs.source.name == "crt_sh"


def test_invalid_asset_type_is_rejected():
    raw = (EXAMPLES / "asset.json").read_text(encoding="utf-8").replace('"subdomain"', '"server"')
    with pytest.raises(ValidationError):
        Asset.model_validate_json(raw)


def test_confidence_out_of_range_is_rejected():
    payload = Observation.model_validate_json((EXAMPLES / "observation.json").read_text(encoding="utf-8")).model_dump()
    payload["confidence"] = 1.5
    with pytest.raises(ValidationError):
        Observation.model_validate(payload)
