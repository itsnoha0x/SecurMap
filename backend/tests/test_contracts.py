from datetime import datetime, timezone
from uuid import uuid4

import pytest
from pydantic import ValidationError

from app.schemas.alert import Alert
from app.schemas.change_event import ChangeEvent
from app.schemas.common import Source
from app.schemas.finding import Finding, VulnerabilityInfo
from app.schemas.scan import Scan
from app.schemas.target import Target

NOW = datetime(2026, 11, 27, 10, 0, tzinfo=timezone.utc)
SRC = Source(name="nvd", source_type="vulnerability_database")


def make_finding(**overrides):
    data = dict(
        scan_id=uuid4(),
        asset_id=uuid4(),
        finding_type="potential_cve",
        title="CVE potentielle sur nginx",
        severity="high",
        source=SRC,
        first_detected_at=NOW,
        last_detected_at=NOW,
    )
    data.update(overrides)
    return Finding(**data)


def test_finding_defaults_to_potential():
    assert make_finding().status == "potential"


def test_finding_with_vulnerability_info():
    f = make_finding(
        vulnerability=VulnerabilityInfo(
            cve_id="CVE-2021-23017", cvss_score=7.7,
            affected_product="nginx", affected_version="1.18.0",
        )
    )
    assert f.vulnerability.cve_id == "CVE-2021-23017"


def test_bad_cve_id_is_rejected():
    with pytest.raises(ValidationError):
        VulnerabilityInfo(cve_id="pas-une-cve")


def test_cvss_out_of_range_is_rejected():
    with pytest.raises(ValidationError):
        VulnerabilityInfo(cve_id="CVE-2021-23017", cvss_score=11)


def test_scan_defaults_to_pending():
    scan = Scan(organization_id=uuid4(), scan_type="passive_discovery", sources=["crt_sh"])
    assert scan.status == "pending"


def test_unknown_scan_status_is_rejected():
    with pytest.raises(ValidationError):
        Scan(organization_id=uuid4(), scan_type="passive_discovery", status="en_cours")


def test_change_event_valid_and_invalid_type():
    base = dict(scan_id=uuid4(), asset_id=uuid4(), severity="info",
                description="nouvel asset", detected_at=NOW)
    assert ChangeEvent(event_type="asset_newly_observed", **base).previous_value is None
    with pytest.raises(ValidationError):
        ChangeEvent(event_type="nouveau", **base)


def test_alert_requires_finding_or_event():
    base = dict(asset_id=uuid4(), title="t", description="d", severity="low", created_at=NOW)
    with pytest.raises(ValidationError):
        Alert(**base)
    assert Alert(finding_id=uuid4(), **base).status == "new"
    assert Alert(event_id=uuid4(), **base).status == "new"


@pytest.mark.parametrize("builder", [
    lambda: make_finding(champ_invente=1),
    lambda: Scan(organization_id=uuid4(), scan_type="x", champ_invente=1),
    lambda: Alert(asset_id=uuid4(), finding_id=uuid4(), title="t", description="d",
                  severity="low", created_at=NOW, champ_invente=1),
])
def test_unknown_fields_are_rejected(builder):
    with pytest.raises(ValidationError):
        builder()


def test_target_accepts_one_or_multiple_authorized_domains():
    organization_id = uuid4()
    single = Target(organization_id=organization_id, name="Example", authorized_domains=["example.com"])
    multiple = Target(organization_id=organization_id, name="Example", authorized_domains=["example.com", "example.org"])
    assert single.authorized_domains == ["example.com"]
    assert multiple.authorized_domains == ["example.com", "example.org"]


def test_target_requires_at_least_one_authorized_domain():
    with pytest.raises(ValidationError):
        Target(organization_id=uuid4(), name="Example", authorized_domains=[])


def test_target_has_authorized_discovery_domains():
    target = Target(organization_id=uuid4(), name="Example", authorized_domains=["example.com"])
    assert target.authorized_domains == ["example.com"]


def test_utc_dates_are_serialized_with_z():
    assert '"first_detected_at":"2026-11-27T10:00:00Z"' in make_finding().model_dump_json()
