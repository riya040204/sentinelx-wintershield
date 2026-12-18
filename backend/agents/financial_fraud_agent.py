"""
SENTINELX WinterShield
Agent 2: Financial Fraud Analyst

Detects suspicious donation and payout patterns using
deterministic, explainable fraud detection rules.
"""

from collections import defaultdict
from datetime import datetime, timedelta, timezone
from statistics import median
from math import isfinite


class FinancialFraudAgent:

    def __init__(self):
        self.agent_name = "Financial Fraud Analyst"
        self.version = "1.1"

    @staticmethod
    def parse_timestamp(value):
        """Convert ISO timestamps into UTC datetime."""
        if isinstance(value, datetime):
            dt = value
        elif isinstance(value, str):
            try:
                dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
            except ValueError:
                return None
        else:
            return None

        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)

        return dt.astimezone(timezone.utc)

    @staticmethod
    def validate_transactions(transactions):
        """Validate transaction input before analysis."""

        if not isinstance(transactions, list):
            raise ValueError("Transactions must be provided as a list.")

        seen_ids = set()

        for index, transaction in enumerate(transactions):

            if not isinstance(transaction, dict):
                raise ValueError(
                    f"Transaction at index {index} must be a dictionary."
                )

            transaction_id = transaction.get("transaction_id")

            if not isinstance(transaction_id, str) or not transaction_id.strip():
                raise ValueError(
                    f"Transaction at index {index} needs a valid transaction_id."
                )

            if transaction_id in seen_ids:
                raise ValueError(
                    f"Duplicate transaction ID: {transaction_id}"
                )

            seen_ids.add(transaction_id)

            transaction_type = transaction.get("type")

            if not isinstance(transaction_type, str):
                raise ValueError(
                    f"Invalid transaction type for {transaction_id}."
                )

            if transaction_type.lower() not in {"donation", "payout"}:
                raise ValueError(
                    f"Unsupported transaction type: {transaction_type}"
                )

            amount = transaction.get("amount")

            if (
                isinstance(amount, bool)
                or not isinstance(amount, (int, float))
                or not isfinite(amount)
                or amount < 0
            ):
                raise ValueError(
                    f"Invalid transaction amount for {transaction_id}."
                )

    def analyze_transactions(self, transactions):

        self.validate_transactions(transactions)

        findings = []
        suspicious_ids = set()

        donations = [
            t for t in transactions
            if t["type"].lower() == "donation"
        ]

        payouts = [
            t for t in transactions
            if t["type"].lower() == "payout"
        ]

        def add_finding(
            finding_type,
            risk_level,
            description,
            records,
            evidence
        ):
            ids = sorted({
                t["transaction_id"] for t in records
            })

            if not ids:
                return

            findings.append({
                "type": finding_type,
                "risk_level": risk_level,
                "description": description,
                "transaction_ids": ids,
                "evidence": evidence
            })

            suspicious_ids.update(ids)

        # -----------------------------------------
        # 1. Repeated Donation Detection
        # -----------------------------------------

        donor_groups = defaultdict(list)

        for transaction in donations:

            donor = transaction.get("donor_id")
            campaign = transaction.get("campaign_id")

            if donor and campaign:
                donor_groups[(donor, campaign)].append(transaction)

        for (donor, campaign), group in donor_groups.items():

            if len(group) >= 3:

                add_finding(
                    "REPEATED_DONATIONS",
                    "MEDIUM",
                    "A donor made three or more donations "
                    "to the same campaign.",
                    group,
                    {
                        "donor_id": donor,
                        "campaign_id": campaign,
                        "transaction_count": len(group)
                    }
                )

        # -----------------------------------------
        # 2. Unusual Donation Amount
        # -----------------------------------------

        donor_history = defaultdict(list)

        ordered_donations = sorted(
            donations,
            key=lambda t: (
                self.parse_timestamp(t.get("timestamp"))
                or datetime.max.replace(tzinfo=timezone.utc)
            )
        )

        for transaction in ordered_donations:

            donor = transaction.get("donor_id")

            if not donor:
                continue

            previous_amounts = donor_history[donor]
            amount = transaction["amount"]

            # Compare against earlier donations only.
            if len(previous_amounts) >= 3:

                baseline = median(previous_amounts)

                if baseline > 0 and amount > baseline * 3:

                    add_finding(
                        "UNUSUAL_DONATION_AMOUNT",
                        "HIGH",
                        "Donation is more than three times "
                        "the donor's historical median donation.",
                        [transaction],
                        {
                            "donor_id": donor,
                            "donation_amount": amount,
                            "historical_median": baseline,
                            "previous_donation_count": len(previous_amounts)
                        }
                    )

            previous_amounts.append(amount)

        # -----------------------------------------
        # 3. Multiple Donors to Same Recipient
        # -----------------------------------------

        recipient_donors = defaultdict(set)
        recipient_transactions = defaultdict(list)

        for transaction in donations:

            recipient = transaction.get("recipient_id")
            donor = transaction.get("donor_id")

            if recipient and donor:

                recipient_donors[recipient].add(donor)
                recipient_transactions[recipient].append(transaction)

        for recipient, donors in recipient_donors.items():

            if len(donors) >= 5:

                add_finding(
                    "SHARED_RECIPIENT_PATTERN",
                    "MEDIUM",
                    "Five or more different donors "
                    "sent donations to the same recipient.",
                    recipient_transactions[recipient],
                    {
                        "recipient_id": recipient,
                        "unique_donors": len(donors)
                    }
                )

        # -----------------------------------------
        # 4. Cumulative Payout Detection
        # -----------------------------------------

        campaign_donations = defaultdict(float)
        campaign_records = defaultdict(list)

        for transaction in donations:

            campaign = transaction.get("campaign_id")

            if campaign:
                campaign_donations[campaign] += transaction["amount"]
                campaign_records[campaign].append(transaction)

        campaign_payouts = defaultdict(list)

        for payout in payouts:

            campaign = payout.get("campaign_id")

            if campaign:
                campaign_payouts[campaign].append(payout)

        for campaign, group in campaign_payouts.items():

            total_payouts = sum(
                p["amount"] for p in group
            )

            total_donations = campaign_donations[campaign]

            if total_payouts > total_donations:

                add_finding(
                    "CUMULATIVE_PAYOUT_EXCEEDS_DONATIONS",
                    "HIGH",
                    "Total payouts exceed the recorded donations "
                    "for the campaign.",
                    campaign_records[campaign] + group,
                    {
                        "campaign_id": campaign,
                        "total_donations": total_donations,
                        "total_payouts": total_payouts,
                        "excess_amount": total_payouts - total_donations
                    }
                )

        # -----------------------------------------
        # 5. Repeated Payout Destination
        # -----------------------------------------

        payout_groups = defaultdict(list)

        for payout in payouts:

            destination = payout.get("recipient_id")

            if destination:
                payout_groups[destination].append(payout)

        for destination, group in payout_groups.items():

            if len(group) >= 3:

                add_finding(
                    "REPEATED_PAYOUT_DESTINATION",
                    "HIGH",
                    "Three or more payouts were sent "
                    "to the same destination.",
                    group,
                    {
                        "recipient_id": destination,
                        "payout_count": len(group),
                        "total_amount": sum(
                            p["amount"] for p in group
                        )
                    }
                )

        # -----------------------------------------
        # 6. Donation-to-Payout Sequence Detection
        # -----------------------------------------

        campaign_events = defaultdict(list)

        for transaction in transactions:

            campaign = transaction.get("campaign_id")
            timestamp = self.parse_timestamp(
                transaction.get("timestamp")
            )

            if campaign and timestamp:
                campaign_events[campaign].append(
                    (timestamp, transaction)
                )

        for campaign, events in campaign_events.items():

            events.sort(key=lambda item: item[0])

            for payout_time, payout in events:

                if payout["type"].lower() != "payout":
                    continue

                window_start = payout_time - timedelta(days=7)

                preceding_donations = [
                    tx
                    for tx_time, tx in events
                    if (
                        tx["type"].lower() == "donation"
                        and window_start <= tx_time < payout_time
                    )
                ]

                if len(preceding_donations) < 3:
                    continue

                donation_total = sum(
                    tx["amount"] for tx in preceding_donations
                )

                typical_amount = median(
                    tx["amount"] for tx in preceding_donations
                )

                if (
                    typical_amount > 0
                    and payout["amount"] >= typical_amount * 5
                    and payout["amount"] > donation_total
                ):

                    add_finding(
                        "DONATION_TO_LARGE_PAYOUT_SEQUENCE",
                        "HIGH",
                        "Three or more donations were followed "
                        "within seven days by a disproportionately "
                        "large payout.",
                        preceding_donations + [payout],
                        {
                            "campaign_id": campaign,
                            "donation_count": len(preceding_donations),
                            "donation_total": donation_total,
                            "median_donation": typical_amount,
                            "payout_amount": payout["amount"],
                            "payout_transaction_id": payout["transaction_id"],
                            "window_days": 7
                        }
                    )

        # -----------------------------------------
        # 7. Financial Exposure Calculation
        # -----------------------------------------

        suspicious_donations = defaultdict(float)
        suspicious_payouts = defaultdict(float)

        for transaction in donations:

            if transaction["transaction_id"] in suspicious_ids:

                campaign = (
                    transaction.get("campaign_id")
                    or "__unassigned__"
                )

                suspicious_donations[campaign] += transaction["amount"]

        for transaction in payouts:

            if transaction["transaction_id"] in suspicious_ids:

                campaign = (
                    transaction.get("campaign_id")
                    or "__unassigned__"
                )

                suspicious_payouts[campaign] += transaction["amount"]

        campaigns = (
            set(suspicious_donations)
            | set(suspicious_payouts)
        )

        # Use the larger amount per campaign to reduce
        # double-counting of donations and their payouts.
        potentially_exposed = sum(
            max(
                suspicious_donations[campaign],
                suspicious_payouts[campaign]
            )
            for campaign in campaigns
        )

        pending_review = sum(
            transaction["amount"]
            for transaction in transactions
            if (
                transaction["transaction_id"] in suspicious_ids
                and str(
                    transaction.get("status", "")
                ).lower() == "pending"
            )
        )

        # -----------------------------------------
        # 8. Risk Scoring
        # -----------------------------------------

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

        # -----------------------------------------
        # 9. Final Structured Output
        # -----------------------------------------

        return {
            "agent": self.agent_name,
            "version": self.version,

            "summary": {
                "total_transactions_analyzed": len(transactions),
                "suspicious_transaction_count": len(suspicious_ids),
                "suspicious_donation_amount": sum(
                    suspicious_donations.values()
                ),
                "suspicious_payout_amount": sum(
                    suspicious_payouts.values()
                ),
                "pending_review_amount": pending_review,
                "potentially_exposed_funds": potentially_exposed,
                "exposure_note": (
                    "Estimated exposure based on flagged transactions. "
                    "This is not confirmed financial loss."
                )
            },

            "risk_score": risk_score,
            "risk_score_note": (
                "Heuristic review score, not a probability of fraud."
            ),
            "risk_level": risk_level,

            "findings": findings,

            "suspicious_transaction_ids": sorted(suspicious_ids)
        }
