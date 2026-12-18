"""
SENTINELX WinterShield
Agent 2: Financial Fraud Analyst

Detects suspicious donation and payout patterns using
deterministic, explainable fraud detection rules.
"""

from collections import defaultdict
from datetime import datetime, timedelta
from statistics import median


class FinancialFraudAgent:

    def __init__(self):
        self.agent_name = "Financial Fraud Analyst"
        self.version = "1.0"

    def analyze_transactions(self, transactions):

        findings = []
        suspicious_ids = set()

        donations = [
            t for t in transactions
            if t.get("type", "").lower() == "donation"
        ]

        payouts = [
            t for t in transactions
            if t.get("type", "").lower() == "payout"
        ]

        # --------------------------------
        # 1. Repeated Donation Detection
        # --------------------------------

        donor_groups = defaultdict(list)

        for transaction in donations:
            key = (
                transaction.get("donor_id"),
                transaction.get("campaign_id")
            )
            donor_groups[key].append(transaction)

        for key, group in donor_groups.items():

            if len(group) >= 3:

                ids = [t["transaction_id"] for t in group]

                findings.append({
                    "type": "REPEATED_DONATIONS",
                    "risk_level": "MEDIUM",
                    "description":
                        "A donor made three or more donations "
                        "to the same campaign.",
                    "transaction_ids": ids,
                    "evidence": {
                        "donor_id": key[0],
                        "campaign_id": key[1],
                        "transaction_count": len(group)
                    }
                })

                suspicious_ids.update(ids)

        # --------------------------------
        # 2. Unusual Donation Amount
        # --------------------------------

        donor_history = defaultdict(list)

        for transaction in donations:
            donor_history[transaction.get("donor_id")].append(
                transaction["amount"]
            )

        for transaction in donations:

            donor_id = transaction.get("donor_id")
            history = donor_history[donor_id]

            if len(history) < 3:
                continue

            typical_amount = median(history)

            if (
                typical_amount > 0
                and transaction["amount"] > typical_amount * 3
            ):

                findings.append({
                    "type": "UNUSUAL_DONATION_AMOUNT",
                    "risk_level": "HIGH",
                    "description":
                        "Donation amount is more than three "
                        "times the donor's median donation.",
                    "transaction_ids": [
                        transaction["transaction_id"]
                    ],
                    "evidence": {
                        "donor_id": donor_id,
                        "donation_amount": transaction["amount"],
                        "median_amount": typical_amount
                    }
                })

                suspicious_ids.add(transaction["transaction_id"])

        # --------------------------------
        # 3. Multiple Donors to Same Recipient
        # --------------------------------

        recipient_donors = defaultdict(set)
        recipient_transactions = defaultdict(list)

        for transaction in donations:

            recipient = transaction.get("recipient_id")

            if recipient:
                recipient_donors[recipient].add(
                    transaction.get("donor_id")
                )

                recipient_transactions[recipient].append(transaction)

        for recipient, donors in recipient_donors.items():

            if len(donors) >= 5:

                group = recipient_transactions[recipient]
                ids = [t["transaction_id"] for t in group]

                findings.append({
                    "type": "SHARED_RECIPIENT_PATTERN",
                    "risk_level": "MEDIUM",
                    "description":
                        "Multiple donors are sending donations "
                        "to the same recipient.",
                    "transaction_ids": ids,
                    "evidence": {
                        "recipient_id": recipient,
                        "unique_donors": len(donors)
                    }
                })

                suspicious_ids.update(ids)

        # --------------------------------
        # 4. Suspicious Payout Detection
        # --------------------------------

        campaign_donations = defaultdict(float)

        for transaction in donations:
            campaign_donations[
                transaction.get("campaign_id")
            ] += transaction["amount"]

        for payout in payouts:

            campaign_id = payout.get("campaign_id")
            total_donations = campaign_donations[campaign_id]

            if (
                total_donations > 0
                and payout["amount"] > total_donations
            ):

                findings.append({
                    "type": "UNUSUAL_PAYOUT",
                    "risk_level": "HIGH",
                    "description":
                        "Payout exceeds the total recorded "
                        "donations for its campaign.",
                    "transaction_ids": [
                        payout["transaction_id"]
                    ],
                    "evidence": {
                        "campaign_id": campaign_id,
                        "payout_amount": payout["amount"],
                        "total_donations": total_donations
                    }
                })

                suspicious_ids.add(payout["transaction_id"])

        # --------------------------------
        # 5. Multiple Payouts to Same Destination
        # --------------------------------

        payout_groups = defaultdict(list)

        for payout in payouts:

            destination = payout.get("recipient_id")

            if destination:
                payout_groups[destination].append(payout)

        for destination, group in payout_groups.items():

            if len(group) >= 3:

                ids = [t["transaction_id"] for t in group]

                findings.append({
                    "type": "REPEATED_PAYOUT_DESTINATION",
                    "risk_level": "HIGH",
                    "description":
                        "Three or more payouts were sent "
                        "to the same destination.",
                    "transaction_ids": ids,
                    "evidence": {
                        "recipient_id": destination,
                        "payout_count": len(group)
                    }
                })

                suspicious_ids.update(ids)

        # --------------------------------
        # 6. Financial Exposure Calculation
        # --------------------------------

        suspicious_donations = sum(
            t["amount"]
            for t in donations
            if t["transaction_id"] in suspicious_ids
        )

        suspicious_payouts = sum(
            t["amount"]
            for t in payouts
            if t["transaction_id"] in suspicious_ids
        )

        pending_review = sum(
            t["amount"]
            for t in transactions
            if (
                t["transaction_id"] in suspicious_ids
                and t.get("status", "").lower() == "pending"
            )
        )

        # Conservative estimate to avoid counting the same
        # money twice as both donation and subsequent payout.

        potentially_exposed = max(
            suspicious_donations,
            suspicious_payouts
        )

        # --------------------------------
        # 7. Risk Score
        # --------------------------------

        risk_score = min(
            100,
            len(suspicious_ids) * 10 + len(findings) * 5
        )

        if risk_score >= 70:
            risk_level = "HIGH"
        elif risk_score >= 30:
            risk_level = "MEDIUM"
        else:
            risk_level = "LOW"

        return {
            "agent": self.agent_name,
            "version": self.version,
            "summary": {
                "total_transactions_analyzed": len(transactions),
                "suspicious_transaction_count": len(suspicious_ids),
                "suspicious_donation_amount": suspicious_donations,
                "suspicious_payout_amount": suspicious_payouts,
                "pending_review_amount": pending_review,
                "potentially_exposed_funds": potentially_exposed
            },
            "risk_score": risk_score,
            "risk_level": risk_level,
            "findings": findings,
            "suspicious_transaction_ids": sorted(suspicious_ids)
        }
