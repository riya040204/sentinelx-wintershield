# SENTINELX WinterShield — Shared Agent Contract

## Purpose
All specialist agents must return structured results that Agent 4
(Lead Investigator) can validate and combine.

## Required specialist agents
- cyber_analyst
- financial_analyst
- graph_analyst

## AgentResult fields
- incident_id: string
- agent: one of the three agent names above
- risk_score: integer from 0 to 100
- findings: list of AgentFinding objects
- potentially_exposed_amount: non-negative number
- recommended_actions: list of strings

## AgentFinding fields
- finding_id: string
- title: string
- description: string
- evidence_ids: list of evidence IDs
- confidence: number from 0.0 to 1.0

## Rules
1. Every result must include the same incident_id.
2. Every finding must reference evidence IDs from the shared event dataset.
3. Risk scores must be integers between 0 and 100.
4. Confidence must be between 0.0 and 1.0.
5. Only financial_analyst may report potentially_exposed_amount.
6. All agents must use the exact field names above.
7. Findings must be based on synthetic demo data or authorized sources.
8. Recommended actions are proposals only; no automatic blocking or
   real financial transactions.

## Agent 4 responsibilities
- Validate all three specialist results.
- Reject inconsistent incident IDs and missing agents.
- Validate evidence references.
- Calculate the combined risk score.
- Calculate financial exposure from the financial agent.
- Produce an explainable investigation report.
- Recommend analyst-approved response actions.
