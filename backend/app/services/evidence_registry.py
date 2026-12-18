
from app.models.evidence import EvidenceRecord


class EvidenceRegistry:

    def __init__(self):
        self._records: dict[str, EvidenceRecord] = {}

    def add(self, record: EvidenceRecord) -> None:
        if record.evidence_id in self._records:
            raise ValueError(
                f"Duplicate evidence ID: {record.evidence_id}"
            )

        self._records[record.evidence_id] = record

    def get(self, evidence_id: str) -> EvidenceRecord | None:
        return self._records.get(evidence_id)

    def validate(
        self,
        evidence_ids: set[str],
        incident_id: str
    ) -> bool:

        for evidence_id in evidence_ids:
            record = self._records.get(evidence_id)

            if record is None:
                return False

            if record.incident_id != incident_id:
                return False

        return True

    def get_all(self) -> list[EvidenceRecord]:
        return list(self._records.values())
