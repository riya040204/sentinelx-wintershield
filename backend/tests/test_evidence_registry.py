
import pytest

from app.models.evidence import EvidenceRecord
from app.services.evidence_registry import EvidenceRegistry


def make_evidence(evidence_id, incident_id="SX-001"):
    return EvidenceRecord(
        evidence_id=evidence_id,
        incident_id=incident_id,
        source="cyber",
        event_type="suspicious_login",
        description="Synthetic suspicious login event",
        synthetic=True,
    )


def test_add_and_retrieve_evidence():
    registry = EvidenceRegistry()
    record = make_evidence("EV-001")

    registry.add(record)

    assert registry.get("EV-001") == record


def test_valid_evidence_for_correct_incident():
    registry = EvidenceRegistry()
    registry.add(make_evidence("EV-001"))

    assert registry.validate({"EV-001"}, "SX-001") is True


def test_evidence_from_another_incident_is_rejected():
    registry = EvidenceRegistry()
    registry.add(make_evidence("EV-001", "SX-002"))

    assert registry.validate({"EV-001"}, "SX-001") is False


def test_unknown_evidence_is_rejected():
    registry = EvidenceRegistry()

    assert registry.validate({"EV-999"}, "SX-001") is False


def test_duplicate_evidence_id_is_rejected():
    registry = EvidenceRegistry()
    registry.add(make_evidence("EV-001"))

    with pytest.raises(ValueError, match="Duplicate"):
        registry.add(make_evidence("EV-001"))
