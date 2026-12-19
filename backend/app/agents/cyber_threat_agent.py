"""
SENTINELX WinterShield
Agent 1: Cyber Threat Analyst

Deterministic, evidence-backed cybersecurity analysis for winter-relief
campaign infrastructure. This module is stdlib-only and returns a plain
dictionary compatible with the Agent 4 Lead Investigator AgentResult contract.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address as parse_ip_address
from typing import Any

# ---------------------------------------------------------------------------
# MITRE ATT&CK Enterprise catalogue (small, explicit; official reference URLs)
# A mapping is emitted only when observed evidence supports it.
# ---------------------------------------------------------------------------
MITRE_TECHNIQUES: dict[str, dict[str, str]] = {
    "T1110.001": {
        "id": "T1110.001",
        "name": "Password Guessing",
        "tactic": "Credential Access",
        "url": "https://attack.mitre.org/techniques/T1110/001/",
    },
    "T1110.003": {
        "id": "T1110.003",
        "name": "Password Spraying",
        "tactic": "Credential Access",
        "url": "https://attack.mitre.org/techniques/T1110/003/",
    },
    "T1078.004": {
        "id": "T1078.004",
        "name": "Cloud Accounts",
        "tactic": "Stealth, Persistence, Privilege Escalation, Initial Access",
        "url": "https://attack.mitre.org/techniques/T1078/004/",
    },
    "T1098.001": {
        "id": "T1098.001",
        "name": "Additional Cloud Credentials",
        "tactic": "Persistence, Privilege Escalation",
        "url": "https://attack.mitre.org/techniques/T1098/001/",
    },
    "T1098.003": {
        "id": "T1098.003",
        "name": "Additional Cloud Roles",
        "tactic": "Persistence, Privilege Escalation",
        "url": "https://attack.mitre.org/techniques/T1098/003/",
    },
    "T1530": {
        "id": "T1530",
        "name": "Data from Cloud Storage",
        "tactic": "Collection",
        "url": "https://attack.mitre.org/techniques/T1530/",
    },
    "T1685.002": {
        "id": "T1685.002",
        "name": "Disable or Modify Cloud Log",
        "tactic": "Defense Impairment",
        "url": "https://attack.mitre.org/techniques/T1685/002/",
    },
}

# ---------------------------------------------------------------------------
# Event normalization constants
# ---------------------------------------------------------------------------
FAILED_LOGIN_TYPES = {
    "login_failed",
    "auth.login.failed",
    "signin_failed",
    "userloginfailed",
    "consolesigninfailure",
}

SUCCESS_LOGIN_TYPES = {
    "login_success",
    "auth.login.success",
    "signin_success",
    "userloginsucceeded",
}

# Generic login types where outcome must be inferred (not assumed success).
AMBIGUOUS_LOGIN_TYPES = {"login", "auth.login", "signin", "consolelogin"}

CLOUD_CREDENTIAL_OPS = {
    "createaccesskey",
    "createloginprofile",
    "createkeypair",
    "importkeypair",
}

# IAM role/permission operations that can conservatively support T1098.003.
CLOUD_IAM_ROLE_PERMISSION_OPS = {
    "createrole",
    "updateassumerolepolicy",
    "attachuserpolicy",
    "putuserpolicy",
    "attachrolepolicy",
    "putrolepolicy",
    "attachgrouppolicy",
    "putgrouppolicy",
}

# Cloud resource-policy modifications (detected separately; no automatic T1098.003 mapping).
CLOUD_RESOURCE_POLICY_OPS = {
    "putbucketpolicy",
}

CLOUD_ROLE_PERMISSION_OPS = CLOUD_IAM_ROLE_PERMISSION_OPS | CLOUD_RESOURCE_POLICY_OPS

# Cloud audit logging modifications/disabling (CloudTrail-focused) that may support T1685.002.
CLOUD_LOGGING_OPS = {"stoplogging", "deletetrail", "updatetrail"}

# Cloud security-monitoring configuration changes (e.g., GuardDuty) - detected separately,
# not mapped to CloudTrail log-tampering (T1685.002) automatically.
CLOUD_MONITORING_CONFIG_OPS = {"deletedetector"}

# Sensitive cloud ops that warrant correlation context (not malicious alone).
SENSITIVE_CLOUD_OPS = CLOUD_CREDENTIAL_OPS | CLOUD_ROLE_PERMISSION_OPS | CLOUD_LOGGING_OPS | CLOUD_MONITORING_CONFIG_OPS | {
    "assumerole",
    "getobject",
    "listbuckets",
    "getcalleridentity",
}

# Normalization of common cloud event names to canonical display names.
CLOUD_OP_CANONICAL = {
    "createaccesskey": "CreateAccessKey",
    "createloginprofile": "CreateLoginProfile",
    "createkeypair": "CreateKeyPair",
    "importkeypair": "ImportKeyPair",
    "createrole": "CreateRole",
    "updateassumerolepolicy": "UpdateAssumeRolePolicy",
    "attachuserpolicy": "AttachUserPolicy",
    "putuserpolicy": "PutUserPolicy",
    "attachrolepolicy": "AttachRolePolicy",
    "putrolepolicy": "PutRolePolicy",
    "putbucketpolicy": "PutBucketPolicy",
    "attachgrouppolicy": "AttachGroupPolicy",
    "putgrouppolicy": "PutGroupPolicy",
    "stoplogging": "StopLogging",
    "deletetrail": "DeleteTrail",
    "updatetrail": "UpdateTrail",
    "deletedetector": "DeleteDetector",
    "getobject": "GetObject",
    "assumerole": "AssumeRole",
    "consolelogin": "ConsoleLogin",
}

SEVERITY_WEIGHTS = {
    "repeated_login_failures": 18,
    "password_spraying": 28,
    "failed_then_success": 32,
    "unfamiliar_ip": 16,
    "unfamiliar_device": 14,
    "mfa_not_used": 12,
    "cloud_credential_creation": 30,
    "cloud_permission_modification": 28,
    "suspicious_cloud_storage_access": 24,
    "cloud_logging_modification": 35,
    "cloud_monitoring_configuration_change": 26,
    "correlated_attack_sequence": 20,
}

DEFAULT_THRESHOLDS = {
    "failed_login_min": 5,
    "failed_login_window_minutes": 10,
    "spray_min_accounts": 5,
    "spray_window_minutes": 15,
    "fail_then_success_min_failures": 3,
    "fail_then_success_window_minutes": 30,
    "storage_getobject_min": 10,
    "storage_window_minutes": 10,
    "correlation_window_minutes": 30,
}


def _safe_str(value: Any) -> str | None:
    if isinstance(value, str):
        stripped = value.strip()
        return stripped if stripped else None
    return None


def _is_bool(value: Any) -> bool:
    return isinstance(value, bool)


def _parse_timestamp(value: Any) -> datetime | None:
    """Parse an ISO-8601 timestamp into a timezone-aware UTC datetime."""
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        # Accept trailing 'Z' and common ISO formats.
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(text)
        except ValueError:
            return None
    else:
        return None

    if dt.tzinfo is None:
        # Assume UTC only when timezone is absent; documented limitation.
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _normalize_ip(value: Any) -> str | None:
    ip_text = _safe_str(value)
    if ip_text is None:
        return None
    # CloudTrail sometimes includes port or "console" markers; keep plain IPs.
    if ip_text.lower() in {"console", "aws internal", "unknown"}:
        return None
    try:
        return str(parse_ip_address(ip_text))
    except ValueError:
        return None


def _lower(value: Any) -> str:
    text = _safe_str(value)
    return text.lower() if text else ""


def _extract_cloud_operation(event: dict[str, Any]) -> str | None:
    # Common aliases: eventName, action, operation, metadata.action/eventName.
    metadata = event.get("metadata")
    if not isinstance(metadata, dict):
        metadata = {}
    for candidate in (
        event.get("eventName"),
        event.get("action"),
        event.get("operation"),
        metadata.get("eventName"),
        metadata.get("action"),
        metadata.get("operation"),
    ):
        text = _safe_str(candidate)
        if text:
            return text
    return None


def _event_type(event: dict[str, Any]) -> str:
    return _lower(event.get("event_type"))


def _is_cloud_event(event: dict[str, Any]) -> bool:
    et = _event_type(event)
    if et in {"cloud_access", "cloudtrail", "cloud_audit", "aws_api_call"}:
        return True
    op = _extract_cloud_operation(event)
    if op:
        return True
    # Presence of CloudTrail-like envelope fields.
    return any(k in event for k in ("eventName", "eventSource", "userIdentity", "requestParameters"))


def _is_login_event(event: dict[str, Any]) -> bool:
    et = _event_type(event)
    if et in FAILED_LOGIN_TYPES or et in SUCCESS_LOGIN_TYPES or et in AMBIGUOUS_LOGIN_TYPES:
        return True
    op = _lower(_extract_cloud_operation(event))
    if op == "consolelogin":
        return True
    return False


def _is_failed_login(event: dict[str, Any]) -> bool:
    et = _event_type(event)
    if et in FAILED_LOGIN_TYPES:
        return True
    op = _lower(_extract_cloud_operation(event))
    metadata = event.get("metadata") if isinstance(event.get("metadata"), dict) else {}
    # ConsoleLogin failure shape (CloudTrail-style or normalized event_type).
    is_console_login = op == "consolelogin" or et == "consolelogin"
    if is_console_login:
        raw = event.get("raw") if isinstance(event.get("raw"), dict) else {}
        response = event.get("responseElements")
        if not isinstance(response, dict):
            response = raw.get("responseElements")
        if isinstance(response, dict):
            if _lower(response.get("ConsoleLogin")) == "failure":
                return True
        if _lower(metadata.get("result")) in {"failure", "failed"}:
            return True
        if _lower(metadata.get("ConsoleLogin")) == "failure":
            return True
        if event.get("success") is False:
            return True
        # If ConsoleLogin has no explicit outcome, do not guess.
        return False
    # Explicit success flag takes precedence for generic failure types.
    if event.get("success") is False and (et in AMBIGUOUS_LOGIN_TYPES or et.startswith("login")):
        # Only treat as failed when event type signals failure or is ambiguous with explicit false.
        if et in AMBIGUOUS_LOGIN_TYPES or et == "login":
            return True
    # Metadata result indicators.
    result = _lower(metadata.get("result")) or _lower(metadata.get("outcome")) or _lower(metadata.get("status"))
    if result in {"failure", "failed", "denied", "error"} and _is_login_event(event):
        return True
    return False


def _is_success_login(event: dict[str, Any]) -> bool:
    et = _event_type(event)
    op = _lower(_extract_cloud_operation(event))
    metadata = event.get("metadata") if isinstance(event.get("metadata"), dict) else {}

    # Explicit failure takes precedence.
    if _is_failed_login(event):
        return False

    if et in SUCCESS_LOGIN_TYPES:
        return True

    is_console_login = op == "consolelogin" or et == "consolelogin"
    if is_console_login:
        raw = event.get("raw") if isinstance(event.get("raw"), dict) else {}
        response = event.get("responseElements")
        if not isinstance(response, dict):
            response = raw.get("responseElements")
        if isinstance(response, dict) and _lower(response.get("ConsoleLogin")) == "success":
            return True
        if _lower(metadata.get("result")) in {"success", "succeeded"}:
            return True
        if event.get("success") is True:
            return True
        # ConsoleLogin with no explicit outcome is not assumed success.
        return False

    # For ambiguous login types (including plain "login"), require explicit success evidence.
    if et in AMBIGUOUS_LOGIN_TYPES or et == "login":
        if event.get("success") is True:
            return True
        result = _lower(metadata.get("result")) or _lower(metadata.get("outcome")) or _lower(metadata.get("status"))
        if result in {"success", "succeeded", "ok"}:
            return True
        # Unknown outcome -> not counted as success.
        return False

    return False

def _normalize_event(raw: Any, index: int) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ValueError(f"Event at index {index} must be a dictionary.")

    metadata = raw.get("metadata")
    if metadata is None:
        metadata = {}
    if not isinstance(metadata, dict):
        raise ValueError(f"Event at index {index} has invalid metadata (must be an object).")

    event_id = _safe_str(raw.get("event_id")) or _safe_str(raw.get("eventID")) or _safe_str(raw.get("id"))
    incident_id = _safe_str(raw.get("incident_id"))
    event_type_raw = _safe_str(raw.get("event_type")) or _safe_str(raw.get("type"))
    if not event_type_raw:
        # Native CloudTrail records may provide eventName without event_type.
        cloudtrail_event_name = _safe_str(raw.get("eventName")) or _safe_str(raw.get("event_name"))
        if cloudtrail_event_name:
            event_type_raw = "cloud_access"
        else:
            raise ValueError(
                f"Event at index {index} is missing required field 'event_type' "
                f"(or a recognizable CloudTrail eventName)."
            )

    # Aliases
    user_id = _safe_str(raw.get("user_id")) or _safe_str(raw.get("actor_id")) or _safe_str(raw.get("principal_id"))
    if not user_id:
        # CloudTrail-style identity.
        user_identity = raw.get("userIdentity")
        if isinstance(user_identity, dict):
            user_id = (
                _safe_str(user_identity.get("userName"))
                or _safe_str(user_identity.get("principalId"))
                or _safe_str(user_identity.get("arn"))
            )
        elif isinstance(user_identity, str):
            user_id = _safe_str(user_identity)
    if not user_id:
        user_id = _safe_str(metadata.get("user_id")) or _safe_str(metadata.get("actor_id"))

    device_id = _safe_str(raw.get("device_id"))
    if not device_id:
        device_meta = metadata.get("device")
        if isinstance(device_meta, dict):
            device_id = _safe_str(device_meta.get("id")) or _safe_str(device_meta.get("device_id"))
        elif isinstance(device_meta, str):
            device_id = _safe_str(device_meta)
        if not device_id:
            device_id = _safe_str(metadata.get("device_id"))

    ip_raw = raw.get("ip_address") if raw.get("ip_address") is not None else raw.get("source_ip")
    if ip_raw is None:
        ip_raw = raw.get("sourceIPAddress")
    if ip_raw is None:
        ip_raw = metadata.get("ip_address") or metadata.get("source_ip")
    ip_address = _normalize_ip(ip_raw)
    # Keep original if it was present but invalid so validation can report it.
    ip_invalid = False
    if ip_raw is not None and _safe_str(ip_raw) is not None and ip_address is None:
        # Could be a non-IP marker like "AWS Internal"; treat as missing unless clearly malformed IP-like.
        raw_ip_text = _safe_str(ip_raw) or ""
        if raw_ip_text.lower() not in {"console", "aws internal", "unknown", "internal"}:
            # If it looks like an IP attempt, flag invalid.
            if any(ch.isdigit() for ch in raw_ip_text) or ":" in raw_ip_text:
                ip_invalid = True

    cloud_resource_id = _safe_str(raw.get("cloud_resource_id")) or _safe_str(raw.get("resource_id"))
    if not cloud_resource_id:
        resources = raw.get("resources")
        if isinstance(resources, list) and resources:
            first = resources[0]
            if isinstance(first, dict):
                cloud_resource_id = _safe_str(first.get("ARN")) or _safe_str(first.get("arn")) or _safe_str(first.get("resource_id"))
            elif isinstance(first, str):
                cloud_resource_id = _safe_str(first)
        if not cloud_resource_id:
            cloud_resource_id = _safe_str(metadata.get("cloud_resource_id")) or _safe_str(metadata.get("resource"))

    timestamp_raw = raw.get("timestamp") if raw.get("timestamp") is not None else raw.get("eventTime")
    if timestamp_raw is None:
        timestamp_raw = metadata.get("timestamp")
    timestamp = _parse_timestamp(timestamp_raw)

    success = raw.get("success") if _is_bool(raw.get("success")) else None

    geo = _safe_str(raw.get("geo")) or _safe_str(metadata.get("geo")) or _safe_str(metadata.get("country"))
    user_agent = _safe_str(raw.get("user_agent")) or _safe_str(metadata.get("user_agent"))

    operation = _extract_cloud_operation(raw)

    normalized = {
        "event_id": event_id,
        "incident_id": incident_id,
        "event_type": event_type_raw,
        "event_type_lower": event_type_raw.lower(),
        "timestamp": timestamp,
        "timestamp_raw": timestamp_raw,
        "user_id": user_id,
        "device_id": device_id,
        "ip_address": ip_address,
        "ip_invalid": ip_invalid,
        "ip_raw": _safe_str(ip_raw),
        "cloud_resource_id": cloud_resource_id,
        "success": success,
        "geo": geo,
        "user_agent": user_agent,
        "metadata": metadata,
        "operation": operation,
        "operation_lower": operation.lower() if isinstance(operation, str) else None,
        "raw": raw,
    }
    return normalized


def _event_label(event: dict[str, Any]) -> str:
    op = event.get("operation")
    if op:
        return str(op)
    return str(event.get("event_type") or "event")


def _mitre_inline(technique_ids: list[str]) -> str:
    parts = []
    for tid in technique_ids:
        tech = MITRE_TECHNIQUES.get(tid)
        if tech:
            parts.append(f"{tech['id']} {tech['name']} ({tech['tactic']})")
    return "; ".join(parts)


def _confidence(base: float, evidence_count: int, *, minimum: float = 0.55, maximum: float = 0.99) -> float:
    # Deterministic confidence: base adjusted slightly by evidence volume, clamped.
    bonus = min(0.15, max(0, evidence_count - 1) * 0.02)
    value = base + bonus
    return round(max(minimum, min(maximum, value)), 2)


def _dedupe_ids(ids: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in ids:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def _sort_events(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    def key(ev: dict[str, Any]) -> tuple[datetime, str]:
        ts = ev.get("timestamp")
        if not isinstance(ts, datetime):
            ts = datetime.max.replace(tzinfo=timezone.utc)
        return (ts, ev.get("event_id") or "")

    return sorted(events, key=key)

class CyberThreatAnalyst:
    """Deterministic cyber threat analyst for SENTINELX WinterShield (Agent 1)."""

    agent_name = "Cyber Threat Analyst"
    agent_id = "cyber_analyst"
    version = "1.0"

    def __init__(self, thresholds: dict[str, Any] | None = None):
        self.thresholds = dict(DEFAULT_THRESHOLDS)
        if thresholds:
            for key, value in thresholds.items():
                if key in self.thresholds and isinstance(value, (int, float)) and value > 0:
                    self.thresholds[key] = value

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------
    def analyze_events(
        self,
        events: list[dict[str, Any]] | None,
        incident_id: str,
        baseline: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Analyze security events and return an Agent 4-compatible AgentResult dict."""
        if not isinstance(incident_id, str) or not incident_id.strip():
            raise ValueError("incident_id must be a non-empty string.")
        incident_id = incident_id.strip()

        if events is None:
            events = []
        if not isinstance(events, list):
            raise ValueError("events must be provided as a list.")

        baseline = baseline if isinstance(baseline, dict) else {}
        known_ips_by_user = self._normalize_baseline_map(baseline.get("known_ips_by_user"))
        known_devices_by_user = self._normalize_baseline_map(baseline.get("known_devices_by_user"))

        normalized = self._validate_and_normalize(events, incident_id)
        sorted_events = _sort_events(normalized)

        findings: list[dict[str, Any]] = []
        finding_keys: set[tuple[Any, ...]] = set()
        finding_counter = 1

        def add_finding(
            *,
            rule_key: str,
            title: str,
            description: str,
            evidence_ids: list[str],
            confidence: float,
            recommended_action: str | None = None,
            dedupe_key: tuple[Any, ...] | None = None,
        ) -> None:
            nonlocal finding_counter
            evidence_ids = _dedupe_ids([eid for eid in evidence_ids if isinstance(eid, str) and eid])
            if not evidence_ids:
                return  # Never fabricate evidence.
            if dedupe_key is None:
                dedupe_key = (rule_key, tuple(evidence_ids), title)
            if dedupe_key in finding_keys:
                return
            finding_keys.add(dedupe_key)
            findings.append(
                {
                    "finding_id": f"CYB-F{finding_counter}",
                    "title": title,
                    "description": description,
                    "evidence_ids": evidence_ids,
                    "confidence": confidence,
                    "_rule_key": rule_key,  # internal only; stripped before return
                    "_recommended_action": recommended_action,
                }
            )
            finding_counter += 1

        # Run detectors.
        self._detect_repeated_login_failures(sorted_events, add_finding)
        self._detect_password_spraying(sorted_events, add_finding)
        self._detect_failed_then_success(sorted_events, add_finding)
        self._detect_unfamiliar_ips(sorted_events, known_ips_by_user, add_finding)
        self._detect_unfamiliar_devices(sorted_events, known_devices_by_user, add_finding)
        self._detect_mfa_not_used(sorted_events, baseline, add_finding)
        self._detect_cloud_credential_creation(sorted_events, add_finding)
        self._detect_cloud_permission_modification(sorted_events, add_finding)
        self._detect_suspicious_cloud_storage_access(sorted_events, add_finding)
        self._detect_cloud_logging_modification(sorted_events, add_finding)
        self._detect_cloud_monitoring_configuration_change(sorted_events, add_finding)
        self._detect_correlated_attack_sequence(sorted_events, add_finding)

        recommended_actions = self._collect_recommendations(findings)
        risk_score = self._calculate_risk_score(findings)

        # Strip internal fields for Agent 4 contract compatibility.
        public_findings = [
            {
                "finding_id": f["finding_id"],
                "title": f["title"],
                "description": f["description"],
                "evidence_ids": list(f["evidence_ids"]),
                "confidence": float(f["confidence"]),
            }
            for f in findings
        ]

        return {
            "incident_id": incident_id,
            "agent": self.agent_id,
            "risk_score": risk_score,
            "findings": public_findings,
            "potentially_exposed_amount": 0,
            "recommended_actions": recommended_actions,
        }
    # ------------------------------------------------------------------
    # Validation / normalization
    # ------------------------------------------------------------------
    def _validate_and_normalize(self, events: list[dict[str, Any]], incident_id: str) -> list[dict[str, Any]]:
        normalized: list[dict[str, Any]] = []
        seen_ids: set[str] = set()

        for index, raw in enumerate(events):
            event = _normalize_event(raw, index)

            event_id = event.get("event_id")
            if not event_id:
                raise ValueError(f"Event at index {index} is missing required field 'event_id'.")
            if event_id in seen_ids:
                raise ValueError(f"Duplicate event ID detected: {event_id}")
            seen_ids.add(event_id)

            ev_incident = event.get("incident_id")
            if not ev_incident:
                raise ValueError(f"Event {event_id} is missing required field 'incident_id'.")
            if ev_incident != incident_id:
                raise ValueError(
                    f"Event {event_id} incident_id '{ev_incident}' does not match requested incident '{incident_id}'."
                )

            if not _safe_str(event.get("event_type")):
                raise ValueError(f"Event {event_id} is missing required field 'event_type'.")

            if event.get("ip_invalid"):
                raise ValueError(
                    f"Event {event_id} has invalid IP address syntax: {event.get('ip_raw')!r}."
                )

            # Timestamp is required for time-window detection per spec. We enforce presence.
            if event.get("timestamp") is None:
                raise ValueError(
                    f"Event {event_id} has missing or invalid timestamp; a valid ISO-8601 timestamp is required."
                )

            normalized.append(event)

        return normalized

    def _normalize_baseline_map(self, value: Any) -> dict[str, set[str]]:
        """Normalize a baseline mapping of entity -> list of known values."""
        result: dict[str, set[str]] = {}
        if not isinstance(value, dict):
            return result
        for key, items in value.items():
            user = _safe_str(key)
            if not user:
                continue
            if isinstance(items, (list, set, tuple)):
                cleaned = {v.strip() for v in items if isinstance(v, str) and v.strip()}
                if cleaned:
                    result[user] = cleaned
        return result

    def _get_known_baseline(self, baseline: dict[str, Any], *keys: str) -> dict[str, set[str]]:
        for key in keys:
            if key in baseline:
                return self._normalize_baseline_map(baseline.get(key))
        return {}

    # ------------------------------------------------------------------
    # AUTH detectors
    # ------------------------------------------------------------------
    def _detect_repeated_login_failures(self, events: list[dict[str, Any]], add_finding) -> None:
        threshold = int(self.thresholds["failed_login_min"])
        window = timedelta(minutes=int(self.thresholds["failed_login_window_minutes"]))
        groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)

        for ev in events:
            if not _is_failed_login(ev):
                continue
            user = ev.get("user_id")
            ip = ev.get("ip_address")
            if user and ip:
                groups[(user, ip)].append(ev)

        for (user, ip), group in groups.items():
            group = _sort_events(group)
            # sliding window: find any window with >= threshold failures
            for i in range(len(group)):
                window_start = group[i]["timestamp"]
                window_events = [e for e in group[i:] if e["timestamp"] - window_start <= window]
                if len(window_events) >= threshold:
                    evidence = [e["event_id"] for e in window_events]
                    window_end = window_events[-1]["timestamp"]
                    duration_minutes = max(1, int((window_end - window_start).total_seconds() // 60))
                    mitre = _mitre_inline(["T1110.001"])
                    desc = (
                        f"{len(window_events)} failed authentication attempts were observed for account '{user}' "
                        f"from IP {ip} within {duration_minutes} minute(s) "
                        f"(window {window_start.isoformat()} to {window_end.isoformat()}). "
                        f"This pattern is consistent with repeated password guessing against a single account. "
                        f"MITRE ATT&CK: {mitre}."
                    )
                    add_finding(
                        rule_key="repeated_login_failures",
                        title="AUTH-001 Repeated login failures (MITRE ATT&CK T1110.001 Password Guessing)",
                        description=desc,
                        evidence_ids=evidence,
                        confidence=_confidence(0.84, len(window_events)),
                        recommended_action=(
                            f"Review authentication logs for account '{user}' from {ip} and require analyst-approved "
                            f"password reset/MFA verification if suspicious activity is confirmed."
                        ),
                        dedupe_key=("repeated_login_failures", user, ip, window_start.isoformat()),
                    )
                    break

    def _detect_password_spraying(self, events: list[dict[str, Any]], add_finding) -> None:
        threshold_accounts = int(self.thresholds["spray_min_accounts"])
        window = timedelta(minutes=int(self.thresholds["spray_window_minutes"]))
        by_ip: dict[str, list[dict[str, Any]]] = defaultdict(list)

        for ev in events:
            if not _is_failed_login(ev):
                continue
            ip = ev.get("ip_address")
            user = ev.get("user_id")
            if ip and user:
                by_ip[ip].append(ev)

        for ip, group in by_ip.items():
            group = _sort_events(group)
            # Sliding window over sorted failures from same IP.
            n = len(group)
            for i in range(n):
                window_start = group[i]["timestamp"]
                window_events = [e for e in group[i:] if e["timestamp"] - window_start <= window]
                distinct_accounts = sorted({e["user_id"] for e in window_events if e.get("user_id")})
                if len(distinct_accounts) >= threshold_accounts:
                    evidence = [e["event_id"] for e in window_events]
                    window_end = window_events[-1]["timestamp"]
                    duration_minutes = max(1, int((window_end - window_start).total_seconds() // 60))
                    mitre = _mitre_inline(["T1110.003"])
                    sample_accounts = ", ".join(distinct_accounts[:6])
                    if len(distinct_accounts) > 6:
                        sample_accounts += f", ... (+{len(distinct_accounts) - 6} more)"
                    desc = (
                        f"{len(window_events)} failed authentication attempts targeting {len(distinct_accounts)} distinct "
                        f"accounts were observed from a single source IP {ip} within {duration_minutes} minute(s) "
                        f"(window {window_start.isoformat()} to {window_end.isoformat()}). "
                        f"Targeted accounts include: {sample_accounts}. "
                        f"This pattern is consistent with password spraying across multiple accounts. "
                        f"MITRE ATT&CK: {mitre}."
                    )
                    add_finding(
                        rule_key="password_spraying",
                        title="AUTH-002 Password spraying (MITRE ATT&CK T1110.003 Password Spraying)",
                        description=desc,
                        evidence_ids=evidence,
                        confidence=_confidence(0.88, len(distinct_accounts)),
                        recommended_action=(
                            f"Review source IP {ip} for spraying activity, enforce MFA/rate limiting, and require "
                            f"analyst-approved credential review for affected accounts."
                        ),
                        dedupe_key=("password_spraying", ip, window_start.isoformat(), tuple(distinct_accounts)),
                    )
                    break
    def _detect_failed_then_success(self, events: list[dict[str, Any]], add_finding) -> None:
        min_failures = int(self.thresholds["fail_then_success_min_failures"])
        window = timedelta(minutes=int(self.thresholds["fail_then_success_window_minutes"]))
        groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)

        for ev in events:
            if not (_is_failed_login(ev) or _is_success_login(ev)):
                continue
            user = ev.get("user_id")
            ip = ev.get("ip_address")
            if user and ip:
                groups[(user, ip)].append(ev)

        for (user, ip), group in groups.items():
            group = _sort_events(group)
            failures: list[dict[str, Any]] = []
            for ev in group:
                if _is_failed_login(ev):
                    failures.append(ev)
                    continue
                if _is_success_login(ev) and len(failures) >= min_failures:
                    window_start = failures[0]["timestamp"]
                    if ev["timestamp"] - window_start <= window:
                        # Use failures within window leading to this success.
                        window_failures = [f for f in failures if ev["timestamp"] - f["timestamp"] <= window]
                        if len(window_failures) < min_failures:
                            failures = []  # reset; success consumed
                            continue
                        evidence = [f["event_id"] for f in window_failures] + [ev["event_id"]]
                        time_diff = ev["timestamp"] - window_failures[-1]["timestamp"]
                        minutes = int(time_diff.total_seconds() // 60)
                        seconds = int(time_diff.total_seconds() % 60)
                        mitre_ids = ["T1110.001"]  # repeated failed-login evidence supports password guessing
                        # Map T1078.004 only when cloud-account context is established.
                        cloud_context = _is_cloud_event(ev) or _lower(_extract_cloud_operation(ev)) == "consolelogin" or _event_type(ev) in {"consolelogin"}
                        if cloud_context:
                            mitre_ids.append("T1078.004")
                        mitre = _mitre_inline(mitre_ids)
                        desc = (
                            f"Account '{user}' had {len(window_failures)} failed login attempt(s) from IP {ip} "
                            f"followed by a successful authentication ({ev['event_id']}) "
                            f"within {minutes}m {seconds}s. "
                            f"Failed events: {', '.join(f['event_id'] for f in window_failures)}. "
                            f"Successful event: {ev['event_id']} at {ev['timestamp'].isoformat()}. "
                            f"Chronological order was verified from timestamps. "
                            f"This is suspicious but not, by itself, confirmed account compromise. "
                            f"MITRE ATT&CK: {mitre}."
                        )
                        add_finding(
                            rule_key="failed_then_success",
                            title=(
                                "AUTH-003 Failed logins followed by success "
                                "(MITRE ATT&CK T1110.001 Password Guessing"
                                + (", T1078.004 Cloud Accounts" if cloud_context else "")
                                + ")"
                            ),
                            description=desc,
                            evidence_ids=evidence,
                            confidence=_confidence(0.9, len(window_failures) + 1),
                            recommended_action=(
                                f"Immediately review account '{user}' activity from {ip}, confirm legitimacy with the user, "
                                f"and require analyst-approved credential rotation/MFA check."
                            ),
                            dedupe_key=("failed_then_success", user, ip, ev["event_id"]),
                        )
                        failures = []
                        continue
                    # Success outside window resets failure chain.
                    failures = []
                elif _is_success_login(ev):
                    # Success without enough preceding failures resets.
                    failures = []

    def _detect_unfamiliar_ips(self, events: list[dict[str, Any]], known_ips_by_user: dict[str, set[str]], add_finding) -> None:
        # No baseline means no confirmed unfamiliar-IP finding.
        if not known_ips_by_user:
            return
        for ev in events:
            if not _is_success_login(ev):
                continue
            user = ev.get("user_id")
            ip = ev.get("ip_address")
            if not user or not ip:
                continue
            known = known_ips_by_user.get(user)
            if not known:
                # No baseline for this specific user -> do not flag as confirmed unfamiliar.
                continue
            if ip in known:
                continue
            mitre_ids = ["T1078.004"] if (_is_cloud_event(ev) or _lower(_extract_cloud_operation(ev)) == "consolelogin") else []
            mitre_suffix = f" MITRE ATT&CK: {_mitre_inline(mitre_ids)}." if mitre_ids else ""
            title = "AUTH-004 Successful login from unfamiliar IP"
            if mitre_ids:
                title += " (MITRE ATT&CK T1078.004 Cloud Accounts)"
            desc = (
                f"Account '{user}' authenticated successfully from IP {ip}, which is not present in the known-IP baseline "
                f"for this account (known IPs: {', '.join(sorted(known))}). "
                f"Baseline was available for this account; the source IP is unfamiliar based on that baseline."
                f"{mitre_suffix}"
            )
            add_finding(
                rule_key="unfamiliar_ip",
                title=title,
                description=desc,
                evidence_ids=[ev["event_id"]],
                confidence=_confidence(0.74, 1),
                recommended_action=(
                    f"Verify whether IP {ip} is expected for '{user}'; if not, require analyst-approved session review and MFA challenge."
                ),
                dedupe_key=("unfamiliar_ip", user, ip),
            )

    def _detect_unfamiliar_devices(self, events: list[dict[str, Any]], known_devices_by_user: dict[str, set[str]], add_finding) -> None:
        if not known_devices_by_user:
            return
        for ev in events:
            if not _is_success_login(ev):
                continue
            user = ev.get("user_id")
            device = ev.get("device_id")
            if not user or not device:
                continue
            known = known_devices_by_user.get(user)
            if not known:
                continue
            if device in known:
                continue
            mitre_ids = ["T1078.004"] if (_is_cloud_event(ev) or _lower(_extract_cloud_operation(ev)) == "consolelogin") else []
            mitre_suffix = f" MITRE ATT&CK: {_mitre_inline(mitre_ids)}." if mitre_ids else ""
            title = "AUTH-005 Successful login from unfamiliar device"
            if mitre_ids:
                title += " (MITRE ATT&CK T1078.004 Cloud Accounts)"
            desc = (
                f"Account '{user}' authenticated successfully from device '{device}', which is not present in the known-device baseline "
                f"for this account (known devices: {', '.join(sorted(known))}). "
                f"Baseline was available for this account; the device is unfamiliar based on that baseline."
                f"{mitre_suffix}"
            )
            add_finding(
                rule_key="unfamiliar_device",
                title=title,
                description=desc,
                evidence_ids=[ev["event_id"]],
                confidence=_confidence(0.72, 1),
                recommended_action=(
                    f"Verify device '{device}' for '{user}'; if unauthorized, require analyst-approved session invalidation and device review."
                ),
                dedupe_key=("unfamiliar_device", user, device),
            )
    def _detect_mfa_not_used(self, events: list[dict[str, Any]], baseline: dict[str, Any], add_finding) -> None:
        # MFA is flagged only when policy/account explicitly requires MFA AND event explicitly states MFA not used.
        required_users: set[str] = set()
        policy = baseline.get("mfa_required_users")
        if isinstance(policy, (list, set, tuple)):
            required_users = {u.strip() for u in policy if isinstance(u, str) and u.strip()}
        # Also accept per-user policy map like {"ORG-1": {"mfa_required": true}}
        policy_map = baseline.get("user_policies")
        if isinstance(policy_map, dict):
            for user, pol in policy_map.items():
                if isinstance(user, str) and isinstance(pol, dict) and pol.get("mfa_required") is True:
                    required_users.add(user.strip())

        for ev in events:
            if not _is_success_login(ev):
                continue
            user = ev.get("user_id")
            if not user:
                continue

            metadata = ev.get("metadata") if isinstance(ev.get("metadata"), dict) else {}
            raw = ev.get("raw") if isinstance(ev.get("raw"), dict) else {}

            # Determine whether MFA was explicitly not used.
            mfa_used = metadata.get("mfa_used")
            mfa_authenticated = metadata.get("mfaAuthenticated")  # CloudTrail ConsoleLogin shape

            # Support MFAUsed from metadata.additionalEventData, top-level additionalEventData,
            # and existing normalized metadata fields.
            additional_data_candidates: list[dict[str, Any]] = []
            if isinstance(metadata.get("additionalEventData"), dict):
                additional_data_candidates.append(metadata["additionalEventData"])
            if isinstance(raw.get("additionalEventData"), dict):
                additional_data_candidates.append(raw["additionalEventData"])
            if isinstance(ev.get("additionalEventData"), dict):
                additional_data_candidates.append(ev["additionalEventData"])

            mfa_used_value = None
            for data in additional_data_candidates:
                if "MFAUsed" in data:
                    mfa_used_value = data.get("MFAUsed")
                    break
                if "mfaused" in data:
                    mfa_used_value = data.get("mfaused")
                    break
                if "mfa_used" in data:
                    mfa_used_value = data.get("mfa_used")
                    break

            explicitly_not_used = False
            explicitly_used = False

            # Explicit boolean metadata field.
            if mfa_used is False:
                explicitly_not_used = True
            elif mfa_used is True:
                explicitly_used = True

            # CloudTrail MFAUsed/additionalEventData values.
            for candidate in (mfa_authenticated, mfa_used_value):
                if isinstance(candidate, bool):
                    if candidate is False:
                        explicitly_not_used = True
                    else:
                        explicitly_used = True
                elif isinstance(candidate, str):
                    lowered = candidate.strip().lower()
                    if lowered in {"no", "false"}:
                        explicitly_not_used = True
                    elif lowered in {"yes", "true"}:
                        explicitly_used = True

            if explicitly_used:
                continue
            if not explicitly_not_used:
                continue  # Missing MFA info is NOT evidence.

            # Policy requirement must be explicit (global policy flag or per-user).
            policy_requires = bool(metadata.get("mfa_required") is True) or (user in required_users)
            # Also accept explicit account-level marker on event.
            if metadata.get("account_mfa_required") is True:
                policy_requires = True
            if not policy_requires:
                continue

            desc = (
                f"Account '{user}' completed a successful authentication (event {ev['event_id']}) "
                f"while the event explicitly indicates MFA was not used and MFA is explicitly required by policy/baseline. "
                f"This is a policy-violation signal based on recorded event fields; it is not proof of compromise."
            )
            add_finding(
                rule_key="mfa_not_used",
                title="AUTH-006 Successful login without required MFA (policy violation signal)",
                description=desc,
                evidence_ids=[ev["event_id"]],
                confidence=_confidence(0.8, 1),
                recommended_action=(
                    f"Enforce MFA for '{user}', review the successful login {ev['event_id']}, and confirm whether an MFA bypass was authorized."
                ),
                dedupe_key=("mfa_not_used", user, ev["event_id"]),
            )

    # ------------------------------------------------------------------
    # CLOUD detectors
    # ------------------------------------------------------------------
    def _detect_cloud_credential_creation(self, events: list[dict[str, Any]], add_finding) -> None:
        for ev in events:
            op = ev.get("operation_lower")
            if not op or op not in CLOUD_CREDENTIAL_OPS:
                continue
            canonical = CLOUD_OP_CANONICAL.get(op, ev.get("operation") or op)
            user = ev.get("user_id") or "unknown-principal"
            resource = ev.get("cloud_resource_id")
            resource_part = f" targeting resource '{resource}'" if resource else ""
            mitre = _mitre_inline(["T1098.001"])
            desc = (
                f"Cloud credential creation operation '{canonical}' was recorded for principal '{user}'{resource_part} "
                f"(event {ev['event_id']} at {ev['timestamp'].isoformat()}). "
                f"Creation of additional cloud credentials can be used to persist access. "
                f"MITRE ATT&CK: {mitre}."
            )
            add_finding(
                rule_key="cloud_credential_creation",
                title=f"CLOUD-001 Additional cloud credential creation ({canonical}, MITRE ATT&CK T1098.001 Additional Cloud Credentials)",
                description=desc,
                evidence_ids=[ev["event_id"]],
                confidence=_confidence(0.86, 1),
                recommended_action=(
                    f"Review '{canonical}' performed by '{user}', verify business justification, and rotate/revoke unauthorized credentials (analyst-approved)."
                ),
                dedupe_key=("cloud_credential_creation", user, canonical, ev["event_id"]),
            )

    def _detect_cloud_permission_modification(self, events: list[dict[str, Any]], add_finding) -> None:
        for ev in events:
            op = ev.get("operation_lower")
            if not op or op not in CLOUD_ROLE_PERMISSION_OPS:
                continue
            canonical = CLOUD_OP_CANONICAL.get(op, ev.get("operation") or op)
            user = ev.get("user_id") or "unknown-principal"
            resource = ev.get("cloud_resource_id")
            resource_part = f" on resource '{resource}'" if resource else ""

            # Resource-policy modifications (e.g., S3 bucket policy) are detected, but not
            # automatically mapped to T1098.003 (which is for additional cloud roles).
            if op in CLOUD_RESOURCE_POLICY_OPS:
                desc = (
                    f"Cloud resource policy modification operation '{canonical}' was recorded for principal '{user}'{resource_part} "
                    f"(event {ev['event_id']} at {ev['timestamp'].isoformat()}). "
                    f"This operation can change access controls on a cloud resource and should be reviewed for unauthorized exposure or privilege changes. "
                    f"No MITRE ATT&CK technique is automatically assigned because the observed evidence does not by itself confirm an additional cloud role assignment."
                )
                add_finding(
                    rule_key="cloud_permission_modification",
                    title=f"CLOUD-002 Cloud resource policy modification ({canonical})",
                    description=desc,
                    evidence_ids=[ev["event_id"]],
                    confidence=_confidence(0.8, 1),
                    recommended_action=(
                        f"Review '{canonical}' by '{user}' for unauthorized resource-policy changes and restore intended access controls if needed (analyst-approved)."
                    ),
                    dedupe_key=("cloud_resource_policy_modification", user, canonical, ev["event_id"]),
                )
                continue

            # T1098.003 applies when the event supports additional cloud roles/permissions.
            mitre = _mitre_inline(["T1098.003"])
            desc = (
                f"Cloud IAM/permission modification operation '{canonical}' was recorded for principal '{user}'{resource_part} "
                f"(event {ev['event_id']} at {ev['timestamp'].isoformat()}). "
                f"This operation can add or change cloud roles/permissions and may enable privilege escalation or persistence. "
                f"MITRE ATT&CK: {mitre}."
            )
            add_finding(
                rule_key="cloud_permission_modification",
                title=f"CLOUD-002 Cloud role/permission modification ({canonical}, MITRE ATT&CK T1098.003 Additional Cloud Roles)",
                description=desc,
                evidence_ids=[ev["event_id"]],
                confidence=_confidence(0.84, 1),
                recommended_action=(
                    f"Review '{canonical}' by '{user}' for least-privilege compliance and revert unauthorized IAM changes (analyst-approved)."
                ),
                dedupe_key=("cloud_permission_modification", user, canonical, ev["event_id"]),
            )
    def _detect_suspicious_cloud_storage_access(self, events: list[dict[str, Any]], add_finding) -> None:
        threshold = int(self.thresholds["storage_getobject_min"])
        window = timedelta(minutes=int(self.thresholds["storage_window_minutes"]))

        # Group GetObject events by (user, resource) when resource exists, else by user.
        groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
        for ev in events:
            op = ev.get("operation_lower")
            if op != "getobject":
                continue
            user = ev.get("user_id")
            if not user:
                continue
            resource = ev.get("cloud_resource_id") or "__any__"
            groups[(user, resource)].append(ev)

        for (user, resource), group in groups.items():
            group = _sort_events(group)
            if len(group) < 2:
                # Single GetObject is not inherently suspicious.
                continue
            for i in range(len(group)):
                window_start = group[i]["timestamp"]
                window_events = [e for e in group[i:] if e["timestamp"] - window_start <= window]
                if len(window_events) >= threshold:
                    evidence = [e["event_id"] for e in window_events]
                    window_end = window_events[-1]["timestamp"]
                    duration_minutes = max(1, int((window_end - window_start).total_seconds() // 60))
                    resource_desc = f"resource '{resource}'" if resource != "__any__" else "cloud storage resources"
                    mitre = _mitre_inline(["T1530"])
                    desc = (
                        f"{len(window_events)} GetObject operations were performed by principal '{user}' against {resource_desc} "
                        f"within {duration_minutes} minute(s) (window {window_start.isoformat()} to {window_end.isoformat()}). "
                        f"This unusually high object-access volume may indicate suspicious data collection from cloud storage. "
                        f"MITRE ATT&CK: {mitre}."
                    )
                    add_finding(
                        rule_key="suspicious_cloud_storage_access",
                        title="CLOUD-003 Suspicious cloud storage access volume (MITRE ATT&CK T1530 Data from Cloud Storage)",
                        description=desc,
                        evidence_ids=evidence,
                        confidence=_confidence(0.78, len(window_events)),
                        recommended_action=(
                            f"Review GetObject activity for '{user}' on {resource_desc}, validate business need, and restrict access if unauthorized (analyst-approved)."
                        ),
                        dedupe_key=("suspicious_cloud_storage_access", user, resource, window_start.isoformat()),
                    )
                    break

    def _detect_cloud_logging_modification(self, events: list[dict[str, Any]], add_finding) -> None:
        for ev in events:
            op = ev.get("operation_lower")
            if not op or op not in CLOUD_LOGGING_OPS:
                continue
            canonical = CLOUD_OP_CANONICAL.get(op, ev.get("operation") or op)
            user = ev.get("user_id") or "unknown-principal"
            resource = ev.get("cloud_resource_id")
            resource_part = f" on resource '{resource}'" if resource else ""
            mitre = _mitre_inline(["T1685.002"])
            desc = (
                f"Cloud audit logging modification operation '{canonical}' was recorded for principal '{user}'{resource_part} "
                f"(event {ev['event_id']} at {ev['timestamp'].isoformat()}). "
                f"Disabling or modifying cloud logging can reduce visibility into follow-on activity. "
                f"MITRE ATT&CK: {mitre}."
            )
            add_finding(
                rule_key="cloud_logging_modification",
                title=f"CLOUD-004 Cloud audit logging modification ({canonical}, MITRE ATT&CK T1685.002 Disable or Modify Cloud Log)",
                description=desc,
                evidence_ids=[ev["event_id"]],
                confidence=_confidence(0.93, 1),
                recommended_action=(
                    f"Immediately review '{canonical}' by '{user}', restore audit logging if disabled, and scope any activity during the visibility gap (analyst-approved)."
                ),
                dedupe_key=("cloud_logging_modification", user, canonical, ev["event_id"]),
            )

    def _detect_cloud_monitoring_configuration_change(self, events: list[dict[str, Any]], add_finding) -> None:
        for ev in events:
            op = ev.get("operation_lower")
            if not op or op not in CLOUD_MONITORING_CONFIG_OPS:
                continue
            canonical = CLOUD_OP_CANONICAL.get(op, ev.get("operation") or op)
            user = ev.get("user_id") or "unknown-principal"
            resource = ev.get("cloud_resource_id")
            resource_part = f" on resource '{resource}'" if resource else ""
            # GuardDuty/security-monitoring detector deletion is not CloudTrail log tampering.
            desc = (
                f"Cloud security-monitoring configuration change operation '{canonical}' was recorded for principal '{user}'{resource_part} "
                f"(event {ev['event_id']} at {ev['timestamp'].isoformat()}). "
                f"This may reduce security monitoring visibility (for example, GuardDuty detector deletion) but it is distinct from CloudTrail log tampering. "
                f"No MITRE ATT&CK technique is automatically assigned for this event without service-specific evidence."
            )
            add_finding(
                rule_key="cloud_monitoring_configuration_change",
                title=f"CLOUD-005 Cloud security-monitoring configuration change ({canonical})",
                description=desc,
                evidence_ids=[ev["event_id"]],
                confidence=_confidence(0.82, 1),
                recommended_action=(
                    f"Review '{canonical}' by '{user}', confirm whether the security-monitoring change was authorized, and restore monitoring coverage if needed (analyst-approved)."
                ),
                dedupe_key=("cloud_monitoring_config_change", user, canonical, ev["event_id"]),
            )
    def _detect_correlated_attack_sequence(self, events: list[dict[str, Any]], add_finding) -> None:
        window = timedelta(minutes=int(self.thresholds["correlation_window_minutes"]))
        by_user: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for ev in events:
            user = ev.get("user_id")
            if user:
                by_user[user].append(ev)

        for user, group in by_user.items():
            group = _sort_events(group)
            failures = [e for e in group if _is_failed_login(e)]
            successes = [e for e in group if _is_success_login(e)]
            sensitive_cloud = [
                e for e in group
                if e.get("operation_lower") in SENSITIVE_CLOUD_OPS
                and not _is_failed_login(e)  # ConsoleLogin failures already handled
                and not (_lower(_extract_cloud_operation(e)) == "consolelogin" and _is_success_login(e))
            ]
            # Also include ConsoleLogin successes as auth, not as sensitive cloud op.

            if not failures or not successes or not sensitive_cloud:
                continue

            for success in successes:
                # Failures before success within window.
                prior_failures = [
                    f for f in failures
                    if f["timestamp"] <= success["timestamp"]
                    and success["timestamp"] - f["timestamp"] <= window
                ]
                if len(prior_failures) < 2:
                    continue
                # Sensitive cloud op after (or at same moment as) success within window.
                follow_on = [
                    c for c in sensitive_cloud
                    if c["timestamp"] >= success["timestamp"]
                    and c["timestamp"] - success["timestamp"] <= window
                ]
                # Also accept cloud op shortly before? No, keep chronological.
                if not follow_on:
                    continue

                # Prefer same IP linkage when available; fall back to account+time correlation only when needed.
                success_ip = success.get("ip_address")
                ip_linked = False
                if success_ip:
                    ip_matched = [f for f in prior_failures if f.get("ip_address") == success_ip]
                    if len(ip_matched) >= 2:
                        linked_failures = ip_matched
                        ip_linked = True
                    else:
                        linked_failures = prior_failures
                        ip_linked = False
                else:
                    linked_failures = prior_failures
                    ip_linked = False
                if len(linked_failures) < 2:
                    continue

                cloud_event = follow_on[0]
                op_name = CLOUD_OP_CANONICAL.get(cloud_event.get("operation_lower") or "", cloud_event.get("operation") or "sensitive cloud operation")
                evidence = [f["event_id"] for f in linked_failures] + [success["event_id"], cloud_event["event_id"]]
                # Determine MITRE mappings based on evidence present.
                mitre_ids = ["T1110.001"]  # repeated failures
                cloud_op_lower = cloud_event.get("operation_lower") or ""
                if cloud_op_lower in CLOUD_CREDENTIAL_OPS:
                    mitre_ids.append("T1098.001")
                elif cloud_op_lower in CLOUD_IAM_ROLE_PERMISSION_OPS:
                    mitre_ids.append("T1098.003")
                elif cloud_op_lower in CLOUD_RESOURCE_POLICY_OPS:
                    # Resource policy change is correlated evidence, but not auto-mapped to T1098.003.
                    pass
                elif cloud_op_lower in CLOUD_LOGGING_OPS:
                    mitre_ids.append("T1685.002")
                elif cloud_op_lower in CLOUD_MONITORING_CONFIG_OPS:
                    # Security-monitoring config change (e.g., GuardDuty DeleteDetector) is not CloudTrail log tampering.
                    pass
                elif cloud_op_lower == "getobject":
                    # Only include T1530 when the storage-access pattern itself is suspicious; correlation alone is contextual.
                    pass
                # Cloud account context for successful use after failures.
                if _is_cloud_event(success) or _lower(_extract_cloud_operation(success)) == "consolelogin" or cloud_op_lower:
                    mitre_ids.append("T1078.004")
                # Deduplicate while preserving order.
                seen = set()
                mitre_ids = [m for m in mitre_ids if not (m in seen or seen.add(m))]
                mitre = _mitre_inline(mitre_ids)

                correlation_basis = (
                    f"with shared source IP {success_ip}"
                    if ip_linked and success_ip
                    else "by account identity and chronological sequence only (no shared source IP linkage established)"
                )
                desc = (
                    f"Correlated suspicious sequence detected for account '{user}': "
                    f"{len(linked_failures)} failed login(s) (e.g. {linked_failures[0]['event_id']}..{linked_failures[-1]['event_id']}) "
                    f"followed by successful authentication ({success['event_id']} at {success['timestamp'].isoformat()}) "
                    f"and then sensitive cloud operation '{op_name}' ({cloud_event['event_id']} at {cloud_event['timestamp'].isoformat()}) "
                    f"within a {int(self.thresholds['correlation_window_minutes'])}-minute window. "
                    f"Events were correlated {correlation_basis}. "
                    f"This sequence indicates elevated risk and warrants immediate analyst review; it is not, by itself, confirmed compromise. "
                    f"MITRE ATT&CK: {mitre}."
                )
                add_finding(
                    rule_key="correlated_attack_sequence",
                    title="CORR-001 Correlated authentication and sensitive cloud activity sequence (MITRE ATT&CK "
                          + ", ".join(f"{MITRE_TECHNIQUES[m]['id']} {MITRE_TECHNIQUES[m]['name']}" for m in mitre_ids)
                          + ")",
                    description=desc,
                    evidence_ids=evidence,
                    confidence=_confidence(0.9, len(evidence)),
                    recommended_action=(
                        f"Escalate '{user}' for immediate analyst review: validate login source, audit '{op_name}' action, "
                        f"and contain access only through analyst-approved response procedures."
                    ),
                    dedupe_key=("correlated_attack_sequence", user, success["event_id"], cloud_event["event_id"]),
                )

    # ------------------------------------------------------------------
    # Scoring / recommendations
    # ------------------------------------------------------------------
    def _calculate_risk_score(self, findings: list[dict[str, Any]]) -> int:
        """Deterministic, confidence-adjusted score capped at 100.

        Method: sum(severity_weight[rule] * confidence) per finding, capped at 100.
        Duplicate event inflation is limited by finding dedupe and by counting each
        finding once. The score is a review-priority signal, not a probability.
        """
        if not findings:
            return 0
        total = 0.0
        for finding in findings:
            rule_key = finding.get("_rule_key", "")
            weight = SEVERITY_WEIGHTS.get(rule_key, 10)
            confidence = finding.get("confidence", 0.5)
            if not isinstance(confidence, (int, float)):
                confidence = 0.5
            total += weight * float(confidence)
        return max(0, min(100, int(round(total))))

    def _collect_recommendations(self, findings: list[dict[str, Any]]) -> list[str]:
        actions: list[str] = []
        seen: set[str] = set()
        for finding in findings:
            action = finding.get("_recommended_action")
            if isinstance(action, str) and action.strip() and action not in seen:
                seen.add(action)
                actions.append(action)
        if not actions:
            actions.append("No immediate cyber threat action required; continue routine monitoring.")
        return actions
