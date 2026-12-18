```python
import unittest

from backend.agents.financial_fraud_agent import FinancialFraudAgent


class TestFinancialFraudAgent(unittest.TestCase):

    def setUp(self):
        self.agent = FinancialFraudAgent()

    # Test 1: Repeated donations
    def test_repeated_donations(self):
        transactions = [
            {
                "transaction_id": "D1",
                "type": "donation",
                "donor_id": "DONOR1",
                "campaign_id": "C1",
                "recipient_id": "R1",
                "amount": 100,
                "timestamp": "2026-12-01T10:00:00Z"
            },
            {
                "transaction_id": "D2",
                "type": "donation",
                "donor_id": "DONOR1",
                "campaign_id": "C1",
                "recipient_id": "R1",
                "amount": 150,
                "timestamp": "2026-12-02T10:00:00Z"
            },
            {
                "transaction_id": "D3",
                "type": "donation",
                "donor_id": "DONOR1",
                "campaign_id": "C1",
                "recipient_id": "R1",
                "amount": 200,
                "timestamp": "2026-12-03T10:00:00Z"
            }
        ]

        result = self.agent.analyze_transactions(transactions)

        self.assertEqual(
            result["summary"]["suspicious_transaction_count"], 3
        )

        self.assertIn("D1", result["suspicious_transaction_ids"])
        self.assertIn("D2", result["suspicious_transaction_ids"])
        self.assertIn("D3", result["suspicious_transaction_ids"])

    # Test 2: Large payout after multiple donations
    def test_large_payout_sequence(self):
        transactions = [
            {
                "transaction_id": "D1",
                "type": "donation",
                "donor_id": "DONOR1",
                "campaign_id": "C2",
                "recipient_id": "R1",
                "amount": 10,
                "timestamp": "2026-12-01T10:00:00Z"
            },
            {
                "transaction_id": "D2",
                "type": "donation",
                "donor_id": "DONOR2",
                "campaign_id": "C2",
                "recipient_id": "R1",
                "amount": 10,
                "timestamp": "2026-12-02T10:00:00Z"
            },
            {
                "transaction_id": "D3",
                "type": "donation",
                "donor_id": "DONOR3",
                "campaign_id": "C2",
                "recipient_id": "R1",
                "amount": 10,
                "timestamp": "2026-12-03T10:00:00Z"
            },
            {
                "transaction_id": "P1",
                "type": "payout",
                "campaign_id": "C2",
                "recipient_id": "R2",
                "amount": 100,
                "timestamp": "2026-12-04T10:00:00Z"
            }
        ]

        result = self.agent.analyze_transactions(transactions)

        self.assertIn("P1", result["suspicious_transaction_ids"])

        finding_types = [
            finding["type"] for finding in result["findings"]
        ]

        self.assertIn(
            "DONATION_TO_LARGE_PAYOUT_SEQUENCE",
            finding_types
        )

    # Test 3: Duplicate transaction ID validation
    def test_duplicate_transaction_validation(self):
        transactions = [
            {
                "transaction_id": "D1",
                "type": "donation",
                "amount": 100
            },
            {
                "transaction_id": "D1",
                "type": "donation",
                "amount": 200
            }
        ]

        with self.assertRaises(ValueError):
            self.agent.analyze_transactions(transactions)

    # Test 4: Suspicious donation exposure calculation
    def test_exposure_summary(self):
        transactions = [
            {
                "transaction_id": "D1",
                "type": "donation",
                "donor_id": "DONOR1",
                "campaign_id": "C3",
                "amount": 100,
                "timestamp": "2026-12-01T10:00:00Z"
            },
            {
                "transaction_id": "D2",
                "type": "donation",
                "donor_id": "DONOR1",
                "campaign_id": "C3",
                "amount": 100,
                "timestamp": "2026-12-02T10:00:00Z"
            },
            {
                "transaction_id": "D3",
                "type": "donation",
                "donor_id": "DONOR1",
                "campaign_id": "C3",
                "amount": 100,
                "timestamp": "2026-12-03T10:00:00Z"
            }
        ]

        result = self.agent.analyze_transactions(transactions)

        self.assertEqual(
            result["summary"]["suspicious_donation_amount"], 300
        )

        self.assertEqual(
            result["summary"]["potentially_exposed_funds"], 300
        )

    # Test 5: Empty transaction list
    def test_empty_transactions(self):
        result = self.agent.analyze_transactions([])

        self.assertEqual(
            result["summary"]["total_transactions_analyzed"], 0
        )

        self.assertEqual(
            result["summary"]["suspicious_transaction_count"], 0
        )

        self.assertEqual(result["risk_level"], "LOW")


if __name__ == "__main__":
    unittest.main()
```
