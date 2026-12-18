# Agent 1 — Cyber Threat Analyst (`cyber_analyst`)

## Purpose
The Cyber Threat Analyst analyzes suspicious authentication activity, device/IP context, and cloud audit events for winter-relief campaign infrastructure. It produces deterministic, evidence-backed findings for the Lead Investigator (Agent 4) without taking autonomous response actions.

## Responsibilities (ownership)
**Owns (Agent 1):**
- Repeated authentication failure detection
- Password spraying detection
- Failed-login followed by successful authentication detection
- Unfamiliar IP analysis (baseline-dependent)
- Unfamiliar device analysis (baseline-dependent)
- Unusual MFA behavior (only when policy + event evidence are explicit)
- Suspicious cloud credential creation detection
- Suspicious IAM permission/role modification detection
- Suspicious cloud storage access pattern detection
- Cloud audit logging modification/disabling detection
- Lightweight correlation of related auth/cloud events (within Agent 1 only)
- MITRE ATT&CK mapping for supported observations
- Cybersecurity-specific risk score (0–100, review-priority signal)
- Structured evidence-backed findings (original event IDs)

**Does NOT own:**
- Donation/transaction fraud analysis or financial exposure (Agent 2)
- Main graph construction / cross-account graph intelligence (Agent 3)
- Final incident narrative or overall SENTINELX incident score (Agent 4)
- Account blocking, payment holds, AWS mutation, or live AWS API calls

## Architecture
- **File:** `backend/app/agents/cyber_threat_agent.py`
- **Style:** standalone, importable Python class; stdlib-only (no FastAPI/Pydantic/LangGraph/NetworkX/external APIs)
- **Deterministic:** same input => same output (rule-based, no ML)
- **Integration-ready:** returns a plain dict compatible with Agent 4's `AgentResult` contract so it can be moved into the Agent 4 `backend/app` layout during team integration.

## Input contract (provisional normalized security event)
The current branch has no finalized shared security-event schema. Agent 1 accepts a provisional normalized structure designed to reconcile with Agent 3's `EventRecord` and Agent 4's evidence system.

```json
{
  "event_id": "EV-101",
  "incident_id": "SX-001",
  "event_type": "login_failed",
  "timestamp": "2026-12-19T10:00:00Z",
  "user_id": "ORG-104",
  "device_id": "DEV-22",
  "ip_address": "198.51.100.24",
  "cloud_resource_id": "RES-51",
  "success": false,
  "geo": "IN-MP",
  "user_agent": "Example Browser",
  "suspicious": false,
  "metadata": {},
  "synthetic": true
}
```

**Required:** `event_id` (or native `eventID`/`id`), `incident_id`, a usable `event_type` (or a recognizable CloudTrail `eventName`), and a valid ISO-8601 `timestamp` (required for time-window detection).
**Optional:** `user_id`, `device_id`, `ip_address`, `cloud_resource_id`, `success`, `geo`, `user_agent`, `suspicious`, `metadata`, `synthetic`.

**Supported aliases (normalized):** `eventID`/`id` -> `event_id` (original ID preserved), `actor_id` -> `user_id`, `source_ip`/`sourceIPAddress` -> `ip_address`, `eventName`/`action`/`operation` -> cloud operation, `eventTime` -> `timestamp`, `metadata.device.id` -> `device_id`, CloudTrail `userIdentity.userName/principalId/arn` -> `user_id`, CloudTrail `resources[].ARN` -> `cloud_resource_id`.
**Event type normalization:** if `event_type`/`type` is supplied it is preserved. If missing but a native CloudTrail `eventName` is present, the event is normalized as `cloud_access` (and `eventName` is preserved as the operation). Events with neither a usable event type nor a recognizable CloudTrail `eventName` are rejected (not silently accepted as `unknown`).

**Auth outcome normalization:**
- Failed: `login_failed`, `auth.login.failed`, `signin_failed`, `userloginfailed`, `consolesigninfailure`; or CloudTrail `ConsoleLogin` with `responseElements.ConsoleLogin=Failure`; or explicit `success=false` for ambiguous login types.
- Success: `login_success`, `auth.login.success`, `signin_success`, `userloginsucceeded`; or CloudTrail `ConsoleLogin` with `responseElements.ConsoleLogin=Success`; or explicit `success=true`/explicit result metadata for ambiguous login types.
- Ambiguous (`login`, `signin`, `ConsoleLogin` with no explicit outcome): **not assumed successful**.

**Validation rules:** original event IDs preserved; incident IDs must match the requested incident; timestamps normalized to timezone-aware UTC; invalid/missing timestamps rejected; invalid IP syntax rejected when an IP is provided; duplicate event IDs rejected; mixed-incident input rejected; no fabricated evidence; secrets/tokens/passwords are not emitted in output.

Use fictional/test IP ranges in fixtures: `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`.

## Baseline input (optional)
```python
baseline = {
    "known_ips_by_user": {"ORG-104": ["192.0.2.10"]},
    "known_devices_by_user": {"ORG-104": ["DEV-01", "DEV-02"]},
    # optional MFA policy context:
    "mfa_required_users": ["ORG-104"],
    "user_policies": {"ORG-104": {"mfa_required": True}}
}
```
- Missing/empty baseline => no confirmed unfamiliar-IP/device finding (no false positive from missing baseline).
- Baseline is **not** constructed from the events being investigated.
- MFA findings require explicit policy requirement AND explicit event evidence that MFA was not used. `MFAUsed` is read from `metadata.additionalEventData`, top-level `additionalEventData`, and existing normalized metadata fields (explicit values like `"No"`/`false` or `"Yes"`/`true` are recognized; missing values are never inferred as unused).

## Detection rules and thresholds (configurable defaults)
| Rule | Description | Default threshold | MITRE ATT&CK |
|---|---|---:|---|
| AUTH-001 | Repeated failed logins for same account + source IP | >= 5 failures within 10 min | T1110.001 Password Guessing |
| AUTH-002 | Password spraying from one source IP across accounts | >= 5 distinct accounts within 15 min | T1110.003 Password Spraying |
| AUTH-003 | Failed logins followed by success (same account + IP) | >= 3 failures then success within 30 min | T1110.001; T1078.004 only when cloud-account context is established |
| AUTH-004 | Successful login from unfamiliar IP | IP not in known-IP baseline (baseline required) | T1078.004 when cloud-account context is established |
| AUTH-005 | Successful login from unfamiliar device | Device not in known-device baseline (baseline required) | T1078.004 when cloud-account context is established |
| AUTH-006 | Successful login without MFA | Only when MFA explicitly required and explicitly not used | (no ATT&CK mapping forced) |
| CLOUD-001 | Additional cloud credential creation | Any supported event (CreateAccessKey/CreateLoginProfile/CreateKeyPair/ImportKeyPair) | T1098.001 Additional Cloud Credentials |
| CLOUD-002 | IAM role/permission modification (identity/policy) | Supported IAM events (CreateRole, Attach*/Put*UserPolicy/RolePolicy/GroupPolicy, UpdateAssumeRolePolicy) | T1098.003 Additional Cloud Roles (conservative, evidence-based) |
| CLOUD-002b | Cloud resource policy modification | `PutBucketPolicy` (resource policy change) | **No automatic MITRE mapping** (not auto-mapped to T1098.003; evidence may not indicate cloud role assignment) |
| CLOUD-003 | Suspicious cloud storage access volume | >= 10 GetObject events for same principal/resource within 10 min (single GetObject not flagged) | T1530 Data from Cloud Storage |
| CLOUD-004 | Cloud audit logging modification/disabling | `StopLogging`, `DeleteTrail`, `UpdateTrail` (when it represents actual cloud logging configuration modification) | T1685.002 Disable or Modify Cloud Log |
| CLOUD-005 | Cloud security-monitoring configuration change | `DeleteDetector` (e.g., GuardDuty detector deletion) | **No automatic T1685.002 mapping** (not CloudTrail logging deletion/tampering) |
| CORR-001 | Correlated auth + sensitive cloud sequence | >= 2 failures then success then sensitive cloud op within 30 min (same user; IP-linked when actually established) | Mapped based on observed evidence (e.g. T1110.001 + T1078.004 + op-specific technique). Shared source IP is claimed only when failed and successful login events truly share the IP; otherwise correlation is described as account identity + chronological sequence only. |

## MITRE ATT&CK catalogue (explicit, evidence-gated)
| Technique | Name | Tactic | Reference |
|---|---|---|---|
| T1110.001 | Password Guessing | Credential Access | https://attack.mitre.org/techniques/T1110/001/ |
| T1110.003 | Password Spraying | Credential Access | https://attack.mitre.org/techniques/T1110/003/ |
| T1078.004 | Cloud Accounts | Stealth, Persistence, Privilege Escalation, Initial Access | https://attack.mitre.org/techniques/T1078/004/ |
| T1098.001 | Additional Cloud Credentials | Persistence, Privilege Escalation | https://attack.mitre.org/techniques/T1098/001/ |
| T1098.003 | Additional Cloud Roles | Persistence, Privilege Escalation | https://attack.mitre.org/techniques/T1098/003/ |
| T1530 | Data from Cloud Storage | Collection | https://attack.mitre.org/techniques/T1530/ |
| T1685.002 | Disable or Modify Cloud Log | Defense Impairment | https://attack.mitre.org/techniques/T1685/002/ |

Mappings are emitted only when observed behavior supports them. When uncertain, mapping is omitted. Because Agent 4's `AgentFinding` has no dedicated MITRE field, mappings are included in `title`/`description` with an evidence-based explanation.

## Risk scoring (cyber-specific)
- **Range:** 0–100 integer, capped at 100.
- **Deterministic & explainable:** `score = min(100, round(sum(severity_weight[rule] * confidence for each finding))))`.
- **Severity weights (base):** repeated_login_failures 18, password_spraying 28, failed_then_success 32, unfamiliar_ip 16, unfamiliar_device 14, mfa_not_used 12, cloud_credential_creation 30, cloud_permission_modification 28, suspicious_cloud_storage_access 24, cloud_logging_modification 35, cloud_monitoring_configuration_change 26, correlated_attack_sequence 20.
- **Scoring category note:** CLOUD-005 (security-monitoring configuration change, e.g. `DeleteDetector`) uses the dedicated internal key `cloud_monitoring_configuration_change` and does **not** contribute to the IAM role/permission-modification score (`cloud_permission_modification`).
- **Confidence-adjusted:** each finding carries a deterministic confidence (0.0–1.0) based on evidence strength/volume; confidence scales the weight.
- **Duplicate resistance:** event IDs are deduped at validation; findings are deduped by rule+entity+evidence key; score counts each finding once.
- **Meaning:** review-priority signal for Agent 1 only — **not a probability of compromise** and **not the overall SENTINELX score**.

## Output contract (exact Agent 4 compatibility)
Agent 1 returns a plain JSON-serializable dict matching Agent 4's `AgentResult`:

```json
{
  "incident_id": "SX-001",
  "agent": "cyber_analyst",
  "risk_score": 82,
  "findings": [
    {
      "finding_id": "CYB-F1",
      "title": "Suspicious authentication activity",
      "description": "Evidence-backed explanation...",
      "evidence_ids": ["EV-101", "EV-102"],
      "confidence": 0.94
    }
  ],
  "potentially_exposed_amount": 0,
  "recommended_actions": ["..."]
}
```

**Contract guarantees:** `agent` is always `cyber_analyst`; `risk_score` int 0–100; `confidence` 0.0–1.0; every finding has >=1 evidence ID; evidence IDs are original input event IDs; `potentially_exposed_amount` is always `0`; recommendations are advisory only; no extra fields.

**Evidence/registry note:** Agent 4's `EvidenceRegistry` validates that referenced evidence IDs exist and belong to the same incident. The integration layer must register corresponding `EvidenceRecord`s for the analyzed events before submitting this `AgentResult` to `InvestigationService`.

## How to import and invoke
```python
from app.agents.cyber_threat_agent import CyberThreatAnalyst

agent = CyberThreatAnalyst()
report = agent.analyze_events(
    events=security_events,
    incident_id="SX-001",
    baseline=security_baseline  # optional
)
```

When running from the repository root with the existing layout, ensure `backend/` is on `PYTHONPATH` (or run tests via `python -m unittest discover -s backend/tests -v`, which uses the test bootstrap). During Agent 4 integration, place this module at `backend/app/agents/cyber_threat_agent.py` (already compatible).

## Tests
Run the full existing test suite (includes Agent 2 regression tests):

```bash
python -m unittest discover -s backend/tests -v
```

Agent 1 tests: `backend/tests/test_cyber_threat_agent.py` (normalization, thresholds, correlation, cloud rules, MITRE mapping, contract compliance, deterministic scoring, invalid input, benign controls, JSON serialization).

## Known limitations
- Rule-based/deterministic only; no ML, no live threat intel, no live AWS calls.
- Timestamp is required for all analyzed events (time-window detection depends on it); missing/invalid timestamps are rejected.
- Generic `login` events without explicit success/failure outcome are not treated as successes (conservative; avoids false positives).
- Unfamiliar IP/device findings require a meaningful baseline for the specific user; missing baseline is not treated as anomaly.
- MFA finding requires both explicit policy requirement and explicit "MFA not used" evidence; missing MFA fields are not evidence.
- Single `GetObject` is not flagged; storage suspicion is volume/sequence-based.
- Correlation is lightweight (user/IP/device/resource + time window) and does not replace Agent 3 graph intelligence.
- IP validation enforces syntax; non-IP markers like "AWS Internal" are treated as missing IP context.

## Integration assumptions requiring team confirmation
1. **Canonical event schema:** provisional field names/aliases above must be reconciled with Agent 3 `EventRecord` and Agent 4 evidence ingestion.
2. **Evidence registration:** integration layer must create `EvidenceRecord` entries for cyber event IDs before Agent 4 validation.
3. **Package layout at merge:** Agent 4 uses `backend/app/...`; this file is placed compatibly, but final import path/package init should be confirmed during merge.
4. **Auth outcome convention:** whether upstream producers will provide `success` explicitly or rely on `event_type`/CloudTrail fields.
5. **Baseline source:** who provides/maintains `known_ips_by_user` / `known_devices_by_user` / MFA policy context (Agent 4/orchestrator vs. config).
6. **Threshold tuning:** defaults are conservative starting points; teams may tune via `CyberThreatAnalyst(thresholds={...})`.
7. **CI workflow:** existing workflow only runs Agent 2 on `feature/agent-2-financial-fraud` push/PR-to-main; it should be extended to include Agent 1 tests (not modified here to avoid unrelated CI changes).
