import json
import os
import sys
import unittest

# Allow `from app.agents.cyber_threat_agent import CyberThreatAnalyst` when tests
# are run from the repository root (python -m unittest discover -s backend/tests -v).
BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from app.agents.cyber_threat_agent import CyberThreatAnalyst  # noqa: E402


def make_login_failed(event_id, ts, user="ORG-104", ip="198.51.100.10", incident="SX-001", device="DEV-1"):
    return {
        "event_id": event_id,
        "incident_id": incident,
        "event_type": "login_failed",
        "timestamp": ts,
        "user_id": user,
        "device_id": device,
        "ip_address": ip,
        "success": False,
        "metadata": {"source": "synthetic"},
        "synthetic": True,
    }


def make_login_success(event_id, ts, user="ORG-104", ip="198.51.100.10", incident="SX-001", device="DEV-1", **extra):
    event = {
        "event_id": event_id,
        "incident_id": incident,
        "event_type": "login_success",
        "timestamp": ts,
        "user_id": user,
        "device_id": device,
        "ip_address": ip,
        "success": True,
        "metadata": {"source": "synthetic"},
        "synthetic": True,
    }
    event.update(extra)
    return event


def make_cloud_event(event_id, ts, operation, user="ORG-104", incident="SX-001", ip="198.51.100.10", resource="arn:aws:s3:::winter-relief"):
    return {
        "event_id": event_id,
        "incident_id": incident,
        "event_type": "cloud_access",
        "timestamp": ts,
        "user_id": user,
        "ip_address": ip,
        "cloud_resource_id": resource,
        "metadata": {"eventName": operation, "source": "synthetic"},
        "synthetic": True,
    }


class TestCyberThreatAgent(unittest.TestCase):
    def setUp(self):
        self.agent = CyberThreatAnalyst()

    def assert_contract(self, report, incident_id="SX-001"):
        self.assertIsInstance(report, dict)
        self.assertEqual(
            set(report.keys()),
            {"incident_id", "agent", "risk_score", "findings", "potentially_exposed_amount", "recommended_actions"},
        )
        self.assertEqual(report["incident_id"], incident_id)
        self.assertEqual(report["agent"], "cyber_analyst")
        self.assertIsInstance(report["risk_score"], int)
        self.assertGreaterEqual(report["risk_score"], 0)
        self.assertLessEqual(report["risk_score"], 100)
        self.assertEqual(report["potentially_exposed_amount"], 0)
        self.assertIsInstance(report["findings"], list)
        self.assertIsInstance(report["recommended_actions"], list)
        for finding in report["findings"]:
            self.assertEqual(set(finding.keys()), {"finding_id", "title", "description", "evidence_ids", "confidence"})
            self.assertIsInstance(finding["finding_id"], str)
            self.assertTrue(finding["title"])
            self.assertTrue(finding["description"])
            self.assertIsInstance(finding["evidence_ids"], list)
            self.assertGreaterEqual(len(finding["evidence_ids"]), 1)
            self.assertIsInstance(finding["confidence"], float)
            self.assertGreaterEqual(finding["confidence"], 0.0)
            self.assertLessEqual(finding["confidence"], 1.0)

    # A. Repeated login failures
    def test_repeated_login_failures_auth001(self):
        events = [
            make_login_failed(f"EV-{i}", f"2026-12-19T10:0{i}:00Z")
            for i in range(5)
        ]
        report = self.agent.analyze_events(events, "SX-001")
        self.assert_contract(report)
        titles = [f["title"] for f in report["findings"]]
        self.assertTrue(any("AUTH-001" in t and "T1110.001" in t for t in titles))
        auth = [f for f in report["findings"] if "AUTH-001" in f["title"]][0]
        self.assertEqual(len(auth["evidence_ids"]), 5)
        self.assertTrue(all(eid.startswith("EV-") for eid in auth["evidence_ids"]))
        self.assertGreater(report["risk_score"], 0)

    # B. Password spraying
    def test_password_spraying_auth002(self):
        events = []
        for i, user in enumerate(["ORG-1", "ORG-2", "ORG-3", "ORG-4", "ORG-5"]):
            events.append(make_login_failed(f"EV-S{i}", f"2026-12-19T11:0{i}:00Z", user=user, ip="198.51.100.50"))
        report = self.agent.analyze_events(events, "SX-001")
        self.assert_contract(report)
        spray = [f for f in report["findings"] if "AUTH-002" in f["title"]]
        self.assertEqual(len(spray), 1)
        self.assertIn("T1110.003", spray[0]["title"])
        self.assertIn("Password Spraying", spray[0]["title"])
        self.assertEqual(len(spray[0]["evidence_ids"]), 5)

    # C. Failed logins followed by success
    def test_failed_then_success_auth003(self):
        events = [
            make_login_failed("EV-1", "2026-12-19T10:00:00Z"),
            make_login_failed("EV-2", "2026-12-19T10:01:00Z"),
            make_login_failed("EV-3", "2026-12-19T10:02:00Z"),
            make_login_success("EV-4", "2026-12-19T10:05:00Z"),
        ]
        report = self.agent.analyze_events(events, "SX-001")
        self.assert_contract(report)
        fts = [f for f in report["findings"] if "AUTH-003" in f["title"]]
        self.assertEqual(len(fts), 1)
        self.assertIn("T1110.001", fts[0]["title"])
        self.assertIn("EV-4", fts[0]["evidence_ids"])
        for eid in ["EV-1", "EV-2", "EV-3"]:
            self.assertIn(eid, fts[0]["evidence_ids"])
        self.assertIn("not, by itself, confirmed", fts[0]["description"].lower())

    # D. Unfamiliar IP with valid baseline
    def test_unfamiliar_ip_with_baseline_auth004(self):
        events = [make_login_success("EV-10", "2026-12-19T10:00:00Z", ip="198.51.100.77")]
        baseline = {"known_ips_by_user": {"ORG-104": ["192.0.2.10"]}}
        report = self.agent.analyze_events(events, "SX-001", baseline=baseline)
        self.assert_contract(report)
        ip_findings = [f for f in report["findings"] if "AUTH-004" in f["title"]]
        self.assertEqual(len(ip_findings), 1)
        self.assertIn("198.51.100.77", ip_findings[0]["description"])
        self.assertIn("EV-10", ip_findings[0]["evidence_ids"])

    # E. Unfamiliar device with valid baseline
    def test_unfamiliar_device_with_baseline_auth005(self):
        events = [make_login_success("EV-11", "2026-12-19T10:00:00Z", device="DEV-UNKNOWN")]
        baseline = {"known_devices_by_user": {"ORG-104": ["DEV-01", "DEV-02"]}}
        report = self.agent.analyze_events(events, "SX-001", baseline=baseline)
        self.assert_contract(report)
        dev = [f for f in report["findings"] if "AUTH-005" in f["title"]]
        self.assertEqual(len(dev), 1)
        self.assertIn("DEV-UNKNOWN", dev[0]["description"])

    # F. Missing baseline does not create confirmed unfamiliar finding
    def test_missing_baseline_no_unfamiliar_finding(self):
        events = [
            make_login_success("EV-12", "2026-12-19T10:00:00Z", ip="198.51.100.77", device="DEV-NEW")
        ]
        report = self.agent.analyze_events(events, "SX-001", baseline={})
        self.assert_contract(report)
        self.assertFalse(any("AUTH-004" in f["title"] or "AUTH-005" in f["title"] for f in report["findings"]))
        # Benign with no baseline should not be high risk
        self.assertLessEqual(report["risk_score"], 20)
    # G. Missing MFA where required and explicitly recorded as unused
    def test_mfa_missing_when_required_auth006(self):
        events = [
            {
                "event_id": "EV-20",
                "incident_id": "SX-001",
                "event_type": "login_success",
                "timestamp": "2026-12-19T10:00:00Z",
                "user_id": "ORG-104",
                "ip_address": "192.0.2.10",
                "success": True,
                "metadata": {"mfa_used": False, "source": "synthetic"},
            }
        ]
        baseline = {"mfa_required_users": ["ORG-104"]}
        report = self.agent.analyze_events(events, "SX-001", baseline=baseline)
        self.assert_contract(report)
        mfa = [f for f in report["findings"] if "AUTH-006" in f["title"]]
        self.assertEqual(len(mfa), 1)
        self.assertIn("EV-20", mfa[0]["evidence_ids"])

    def test_mfa_missing_info_not_flagged(self):
        # Missing MFA info must NOT be treated as disabled MFA.
        events = [make_login_success("EV-21", "2026-12-19T10:00:00Z")]
        baseline = {"mfa_required_users": ["ORG-104"]}
        report = self.agent.analyze_events(events, "SX-001", baseline=baseline)
        self.assertFalse(any("AUTH-006" in f["title"] for f in report["findings"]))

    # H. CreateAccessKey
    def test_cloud_credential_creation_cloud001(self):
        events = [make_cloud_event("EV-30", "2026-12-19T10:00:00Z", "CreateAccessKey")]
        report = self.agent.analyze_events(events, "SX-001")
        self.assert_contract(report)
        cred = [f for f in report["findings"] if "CLOUD-001" in f["title"]]
        self.assertEqual(len(cred), 1)
        self.assertIn("T1098.001", cred[0]["title"])
        self.assertIn("CreateAccessKey", cred[0]["description"])

    # I. IAM permission / role modification
    def test_cloud_permission_modification_cloud002(self):
        events = [make_cloud_event("EV-31", "2026-12-19T10:00:00Z", "AttachRolePolicy", resource="arn:aws:iam::123456789012:role/ReliefAdmin")]
        report = self.agent.analyze_events(events, "SX-001")
        self.assert_contract(report)
        perm = [f for f in report["findings"] if "CLOUD-002" in f["title"]]
        self.assertEqual(len(perm), 1)
        self.assertIn("T1098.003", perm[0]["title"])
        self.assertIn("AttachRolePolicy", perm[0]["description"])

    # J. Suspicious GetObject sequence
    def test_suspicious_getobject_sequence_cloud003(self):
        events = [
            make_cloud_event(f"EV-G{i}", f"2026-12-19T10:0{i}:00Z", "GetObject", resource="arn:aws:s3:::relief-data/file{i}.csv")
            for i in range(10)
        ]
        report = self.agent.analyze_events(events, "SX-001")
        self.assert_contract(report)
        storage = [f for f in report["findings"] if "CLOUD-003" in f["title"]]
        self.assertEqual(len(storage), 1)
        self.assertIn("T1530", storage[0]["title"])
        self.assertGreaterEqual(len(storage[0]["evidence_ids"]), 10)

    def test_single_getobject_not_suspicious(self):
        events = [make_cloud_event("EV-G1", "2026-12-19T10:00:00Z", "GetObject")]
        report = self.agent.analyze_events(events, "SX-001")
        self.assertFalse(any("CLOUD-003" in f["title"] for f in report["findings"]))

    # K. StopLogging / DeleteTrail
    def test_cloud_logging_modification_cloud004(self):
        events = [make_cloud_event("EV-40", "2026-12-19T10:00:00Z", "StopLogging", resource="arn:aws:cloudtrail:us-east-1:123456789012:trail/main")]
        report = self.agent.analyze_events(events, "SX-001")
        self.assert_contract(report)
        logf = [f for f in report["findings"] if "CLOUD-004" in f["title"]]
        self.assertEqual(len(logf), 1)
        self.assertIn("T1685.002", logf[0]["title"])
        self.assertIn("Disable or Modify Cloud Log", logf[0]["title"])

    def test_delete_trail_detected(self):
        events = [make_cloud_event("EV-41", "2026-12-19T10:00:00Z", "DeleteTrail")]
        report = self.agent.analyze_events(events, "SX-001")
        self.assertTrue(any("CLOUD-004" in f["title"] and "DeleteTrail" in f["description"] for f in report["findings"]))

    # L. Correlated suspicious login and sensitive cloud operation
    def test_correlated_sequence_corr001(self):
        events = [
            make_login_failed("EV-1", "2026-12-19T10:00:00Z"),
            make_login_failed("EV-2", "2026-12-19T10:01:00Z"),
            make_login_failed("EV-3", "2026-12-19T10:02:00Z"),
            make_login_success("EV-4", "2026-12-19T10:05:00Z"),
            make_cloud_event("EV-5", "2026-12-19T10:06:00Z", "CreateAccessKey"),
        ]
        report = self.agent.analyze_events(events, "SX-001")
        self.assert_contract(report)
        corr = [f for f in report["findings"] if "CORR-001" in f["title"]]
        self.assertTrue(len(corr) >= 1)
        # Correlated finding should include evidence across the sequence
        corr_ids = set(corr[0]["evidence_ids"])
        self.assertIn("EV-4", corr_ids)
        self.assertIn("EV-5", corr_ids)
        self.assertTrue(any(e in corr_ids for e in ["EV-1", "EV-2", "EV-3"]))

    # M. Benign authorized login
    def test_benign_authorized_login(self):
        events = [make_login_success("EV-B1", "2026-12-19T09:00:00Z", ip="192.0.2.10", device="DEV-01")]
        baseline = {
            "known_ips_by_user": {"ORG-104": ["192.0.2.10"]},
            "known_devices_by_user": {"ORG-104": ["DEV-01"]},
        }
        report = self.agent.analyze_events(events, "SX-001", baseline=baseline)
        self.assert_contract(report)
        self.assertEqual(report["risk_score"], 0)
        self.assertEqual(report["findings"], [])

    # N. Benign cloud activity (single GetObject is not enough; unrelated benign op not in monitored set)
    def test_benign_cloud_activity(self):
        events = [
            {
                "event_id": "EV-C1",
                "incident_id": "SX-001",
                "event_type": "cloud_access",
                "timestamp": "2026-12-19T10:00:00Z",
                "user_id": "ORG-104",
                "ip_address": "192.0.2.10",
                "cloud_resource_id": "arn:aws:s3:::relief-public",
                "metadata": {"eventName": "ListBuckets", "source": "synthetic"},
            }
        ]
        report = self.agent.analyze_events(events, "SX-001")
        self.assert_contract(report)
        # ListBuckets alone is not a configured high-risk rule
        self.assertFalse(any("CLOUD-" in f["title"] for f in report["findings"]))

    # O. Missing optional fields
    def test_missing_optional_fields(self):
        events = [
            {
                "event_id": "EV-M1",
                "incident_id": "SX-001",
                "event_type": "login_failed",
                "timestamp": "2026-12-19T10:00:00Z",
            }
        ]
        # Should not crash; missing optional fields handled
        report = self.agent.analyze_events(events, "SX-001")
        self.assert_contract(report)

    # P. Invalid timestamps
    def test_invalid_timestamp_raises(self):
        events = [
            {
                "event_id": "EV-BADTS",
                "incident_id": "SX-001",
                "event_type": "login_failed",
                "timestamp": "not-a-timestamp",
            }
        ]
        with self.assertRaises(ValueError):
            self.agent.analyze_events(events, "SX-001")

    # Q. Duplicate event IDs
    def test_duplicate_event_ids_rejected(self):
        events = [
            make_login_failed("EV-DUP", "2026-12-19T10:00:00Z"),
            make_login_failed("EV-DUP", "2026-12-19T10:01:00Z"),
        ]
        with self.assertRaises(ValueError):
            self.agent.analyze_events(events, "SX-001")

    # R. Events from different incidents
    def test_different_incident_rejected(self):
        events = [make_login_failed("EV-X1", "2026-12-19T10:00:00Z", incident="SX-OTHER")]
        with self.assertRaises(ValueError):
            self.agent.analyze_events(events, "SX-001")

    # S. Invalid IP addresses
    def test_invalid_ip_rejected(self):
        events = [
            {
                "event_id": "EV-BADIP",
                "incident_id": "SX-001",
                "event_type": "login_failed",
                "timestamp": "2026-12-19T10:00:00Z",
                "ip_address": "999.999.999.999",
            }
        ]
        with self.assertRaises(ValueError):
            self.agent.analyze_events(events, "SX-001")

    # T. Empty event list
    def test_empty_event_list(self):
        report = self.agent.analyze_events([], "SX-001")
        self.assert_contract(report)
        self.assertEqual(report["risk_score"], 0)
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["potentially_exposed_amount"], 0)

    def test_alias_normalization_actor_sourceip_eventname_eventtime(self):
        # Uses aliases: actor_id, source_ip, eventTime, eventName, metadata.device.id
        events = [
            {
                "event_id": "EV-A1",
                "incident_id": "SX-001",
                "event_type": "cloud_access",
                "eventTime": "2026-12-19T10:00:00Z",
                "actor_id": "ORG-104",
                "source_ip": "198.51.100.20",
                "eventName": "CreateAccessKey",
                "metadata": {"device": {"id": "DEV-X"}},
            }
        ]
        report = self.agent.analyze_events(events, "SX-001")
        self.assert_contract(report)
        self.assertTrue(any("CLOUD-001" in f["title"] for f in report["findings"]))
        # evidence ID is preserved
        self.assertIn("EV-A1", report["findings"][0]["evidence_ids"])

    def test_generic_login_unknown_outcome_not_treated_as_success(self):
        # A generic "login" with no explicit success should NOT trigger unfamiliar-IP/device findings.
        events = [
            {
                "event_id": "EV-U1",
                "incident_id": "SX-001",
                "event_type": "login",
                "timestamp": "2026-12-19T10:00:00Z",
                "user_id": "ORG-104",
                "ip_address": "198.51.100.200",
                "device_id": "DEV-NEW",
                # no success field, no result metadata
            }
        ]
        baseline = {
            "known_ips_by_user": {"ORG-104": ["192.0.2.10"]},
            "known_devices_by_user": {"ORG-104": ["DEV-01"]},
        }
        report = self.agent.analyze_events(events, "SX-001", baseline=baseline)
        self.assert_contract(report)
        self.assertFalse(any("AUTH-004" in f["title"] or "AUTH-005" in f["title"] for f in report["findings"]))

    def test_explicit_success_false_generic_login_is_failure(self):
        # generic login + success=false should be treated as failed
        events = []
        for i in range(5):
            events.append({
                "event_id": f"EV-F{i}",
                "incident_id": "SX-001",
                "event_type": "login",
                "timestamp": f"2026-12-19T10:0{i}:00Z",
                "user_id": "ORG-104",
                "ip_address": "198.51.100.10",
                "success": False,
            })
        report = self.agent.analyze_events(events, "SX-001")
        self.assertTrue(any("AUTH-001" in f["title"] for f in report["findings"]))

    def test_timestamp_normalization_z_suffix(self):
        events = [make_login_success("EV-TZ", "2026-12-19T10:00:00Z")]
        # Should parse and not crash; also contract holds
        report = self.agent.analyze_events(events, "SX-001")
        self.assert_contract(report)

    def test_json_serializable_output(self):
        events = [
            make_login_failed("EV-J1", "2026-12-19T10:00:00Z"),
            make_login_failed("EV-J2", "2026-12-19T10:01:00Z"),
            make_login_failed("EV-J3", "2026-12-19T10:02:00Z"),
            make_login_success("EV-J4", "2026-12-19T10:05:00Z"),
            make_cloud_event("EV-J5", "2026-12-19T10:06:00Z", "StopLogging"),
        ]
        report = self.agent.analyze_events(events, "SX-001")
        dumped = json.dumps(report)
        loaded = json.loads(dumped)
        self.assertEqual(loaded["agent"], "cyber_analyst")
        self.assertEqual(loaded["potentially_exposed_amount"], 0)

    def test_deterministic_scoring(self):
        events = [
            make_login_failed("EV-D1", "2026-12-19T10:00:00Z"),
            make_login_failed("EV-D2", "2026-12-19T10:01:00Z"),
            make_login_failed("EV-D3", "2026-12-19T10:02:00Z"),
            make_login_failed("EV-D4", "2026-12-19T10:03:00Z"),
            make_login_failed("EV-D5", "2026-12-19T10:04:00Z"),
        ]
        r1 = self.agent.analyze_events(list(events), "SX-001")
        r2 = self.agent.analyze_events(list(events), "SX-001")
        self.assertEqual(r1, r2)

    def test_evidence_ids_are_original_event_ids(self):
        events = [make_cloud_event("EV-REAL-1", "2026-12-19T10:00:00Z", "DeleteTrail")]
        report = self.agent.analyze_events(events, "SX-001")
        known_ids = {e["event_id"] for e in events}
        for finding in report["findings"]:
            for eid in finding["evidence_ids"]:
                self.assertIn(eid, known_ids)

    def test_risk_score_capped_at_100(self):
        # Many severe events should cap at 100
        events = []
        # password spraying
        for i, user in enumerate(["U1", "U2", "U3", "U4", "U5"]):
            events.append(make_login_failed(f"EV-S{i}", f"2026-12-19T09:0{i}:00Z", user=user, ip="198.51.100.50"))
        # failed then success
        events += [
            make_login_failed("EV-F1", "2026-12-19T10:00:00Z", user="U6", ip="198.51.100.60"),
            make_login_failed("EV-F2", "2026-12-19T10:01:00Z", user="U6", ip="198.51.100.60"),
            make_login_failed("EV-F3", "2026-12-19T10:02:00Z", user="U6", ip="198.51.100.60"),
            make_login_success("EV-F4", "2026-12-19T10:03:00Z", user="U6", ip="198.51.100.60"),
        ]
        # cloud badness
        events.append(make_cloud_event("EV-C1", "2026-12-19T10:04:00Z", "StopLogging", user="U6"))
        events.append(make_cloud_event("EV-C2", "2026-12-19T10:05:00Z", "CreateAccessKey", user="U6"))
        events.append(make_cloud_event("EV-C3", "2026-12-19T10:06:00Z", "AttachUserPolicy", user="U6"))
        report = self.agent.analyze_events(events, "SX-001")
        self.assert_contract(report)
        self.assertLessEqual(report["risk_score"], 100)
        self.assertGreaterEqual(report["risk_score"], 70)

    def test_cloudtrail_consolelogin_failure_and_success(self):
        # CloudTrail-style ConsoleLogin failure then success
        events = [
            {
                "event_id": "EV-CT1",
                "incident_id": "SX-001",
                "event_type": "ConsoleLogin",
                "eventTime": "2026-12-19T10:00:00Z",
                "userIdentity": {"userName": "ORG-104"},
                "sourceIPAddress": "198.51.100.10",
                "responseElements": {"ConsoleLogin": "Failure"},
            },
            {
                "event_id": "EV-CT2",
                "incident_id": "SX-001",
                "event_type": "ConsoleLogin",
                "eventTime": "2026-12-19T10:01:00Z",
                "userIdentity": {"userName": "ORG-104"},
                "sourceIPAddress": "198.51.100.10",
                "responseElements": {"ConsoleLogin": "Failure"},
            },
            {
                "event_id": "EV-CT3",
                "incident_id": "SX-001",
                "event_type": "ConsoleLogin",
                "eventTime": "2026-12-19T10:02:00Z",
                "userIdentity": {"userName": "ORG-104"},
                "sourceIPAddress": "198.51.100.10",
                "responseElements": {"ConsoleLogin": "Failure"},
            },
            {
                "event_id": "EV-CT4",
                "incident_id": "SX-001",
                "event_type": "ConsoleLogin",
                "eventTime": "2026-12-19T10:03:00Z",
                "userIdentity": {"userName": "ORG-104"},
                "sourceIPAddress": "198.51.100.10",
                "responseElements": {"ConsoleLogin": "Success"},
            },
        ]
        report = self.agent.analyze_events(events, "SX-001")
        self.assert_contract(report)
        # Should detect failed-then-success
        self.assertTrue(any("AUTH-003" in f["title"] for f in report["findings"]))

    def test_missing_required_event_id_rejected(self):
        events = [{"incident_id": "SX-001", "event_type": "login_failed", "timestamp": "2026-12-19T10:00:00Z"}]
        with self.assertRaises(ValueError):
            self.agent.analyze_events(events, "SX-001")



    def test_putbucketpolicy_detected_without_t1098_003(self):
        events = [make_cloud_event("EV-PB1", "2026-12-19T10:00:00Z", "PutBucketPolicy", resource="arn:aws:s3:::winter-relief")]
        report = self.agent.analyze_events(events, "SX-001")
        self.assert_contract(report)
        policy = [f for f in report["findings"] if "PutBucketPolicy" in f["title"] or "PutBucketPolicy" in f["description"]]
        self.assertEqual(len(policy), 1)
        self.assertNotIn("T1098.003", policy[0]["title"])
        self.assertNotIn("T1098.003", policy[0]["description"])
        self.assertNotIn("MITRE ATT&CK:", policy[0]["description"])
        self.assertIn("resource policy modification", policy[0]["title"].lower())
        self.assertEqual(policy[0]["evidence_ids"], ["EV-PB1"])

    def test_attachrolepolicy_still_maps_to_t1098_003(self):
        events = [make_cloud_event("EV-AR1", "2026-12-19T10:00:00Z", "AttachRolePolicy", resource="arn:aws:iam::123456789012:role/ReliefAdmin")]
        report = self.agent.analyze_events(events, "SX-001")
        iam = [f for f in report["findings"] if "AttachRolePolicy" in f["title"]]
        self.assertEqual(len(iam), 1)
        self.assertIn("T1098.003", iam[0]["title"])

    def test_deletedetector_not_mapped_to_t1685_002(self):
        events = [make_cloud_event("EV-GD1", "2026-12-19T10:00:00Z", "DeleteDetector", resource="arn:aws:guardduty:us-east-1:123456789012:detector/abc")]
        report = self.agent.analyze_events(events, "SX-001")
        self.assert_contract(report)
        gd = [f for f in report["findings"] if "DeleteDetector" in f["title"] or "DeleteDetector" in f["description"]]
        self.assertEqual(len(gd), 1)
        self.assertNotIn("T1685.002", gd[0]["title"])
        self.assertNotIn("T1685.002", gd[0]["description"])
        self.assertNotIn("MITRE ATT&CK:", gd[0]["description"])
        self.assertIn("distinct from CloudTrail log tampering", gd[0]["description"])
        self.assertIn("security-monitoring", gd[0]["title"].lower())

    def test_stoplogging_still_mapped_to_t1685_002(self):
        events = [make_cloud_event("EV-SL1", "2026-12-19T10:00:00Z", "StopLogging", resource="arn:aws:cloudtrail:us-east-1:123456789012:trail/main")]
        report = self.agent.analyze_events(events, "SX-001")
        sl = [f for f in report["findings"] if "StopLogging" in f["title"]]
        self.assertEqual(len(sl), 1)
        self.assertIn("T1685.002", sl[0]["title"])

    def test_corr001_different_ips_does_not_claim_shared_ip(self):
        # Failures from one IP, success from a different IP, then sensitive cloud op.
        events = [
            make_login_failed("EV-F1", "2026-12-19T10:00:00Z", user="ORG-9", ip="198.51.100.10"),
            make_login_failed("EV-F2", "2026-12-19T10:01:00Z", user="ORG-9", ip="198.51.100.10"),
            make_login_failed("EV-F3", "2026-12-19T10:02:00Z", user="ORG-9", ip="198.51.100.10"),
            make_login_success("EV-S1", "2026-12-19T10:05:00Z", user="ORG-9", ip="203.0.113.55"),  # different IP
            make_cloud_event("EV-C1", "2026-12-19T10:06:00Z", "CreateAccessKey", user="ORG-9", ip="203.0.113.55"),
        ]
        report = self.agent.analyze_events(events, "SX-001")
        self.assert_contract(report)
        corr = [f for f in report["findings"] if "CORR-001" in f["title"]]
        self.assertTrue(len(corr) >= 1)
        desc = corr[0]["description"]
        self.assertNotIn("with shared source IP", desc)
        self.assertIn("no shared source IP linkage established", desc)
        self.assertIn("account identity and chronological sequence only", desc)
        # Evidence IDs should still be accurate
        for eid in ["EV-F1", "EV-F2", "EV-F3", "EV-S1", "EV-C1"]:
            self.assertIn(eid, corr[0]["evidence_ids"])

    def test_corr001_matching_ip_claims_shared_ip(self):
        events = [
            make_login_failed("EV-F1", "2026-12-19T10:00:00Z", user="ORG-9", ip="198.51.100.10"),
            make_login_failed("EV-F2", "2026-12-19T10:01:00Z", user="ORG-9", ip="198.51.100.10"),
            make_login_failed("EV-F3", "2026-12-19T10:02:00Z", user="ORG-9", ip="198.51.100.10"),
            make_login_success("EV-S1", "2026-12-19T10:05:00Z", user="ORG-9", ip="198.51.100.10"),
            make_cloud_event("EV-C1", "2026-12-19T10:06:00Z", "CreateAccessKey", user="ORG-9", ip="198.51.100.10"),
        ]
        report = self.agent.analyze_events(events, "SX-001")
        corr = [f for f in report["findings"] if "CORR-001" in f["title"]]
        self.assertTrue(len(corr) >= 1)
        self.assertIn("shared source IP 198.51.100.10", corr[0]["description"])



    def test_native_cloudtrail_event_id_and_eventname_normalization(self):
        # Native CloudTrail-style event: no event_type, uses eventID/eventName/eventTime/sourceIPAddress.
        events = [
            {
                "eventID": "ct-evt-12345",
                "incident_id": "SX-CT-001",
                "eventName": "CreateAccessKey",
                "eventTime": "2026-12-19T10:00:00Z",
                "eventSource": "iam.amazonaws.com",
                "userIdentity": {"userName": "ORG-104"},
                "sourceIPAddress": "198.51.100.20",
            }
        ]
        report = self.agent.analyze_events(events, "SX-CT-001")
        self.assert_contract(report, incident_id="SX-CT-001")
        # Should detect credential creation and preserve original CloudTrail eventID
        cred = [f for f in report["findings"] if "CLOUD-001" in f["title"]]
        self.assertEqual(len(cred), 1)
        self.assertIn("ct-evt-12345", cred[0]["evidence_ids"])

    def test_missing_event_type_and_no_cloudtrail_eventname_rejected(self):
        events = [
            {
                "event_id": "EV-NOTYPE",
                "incident_id": "SX-001",
                "timestamp": "2026-12-19T10:00:00Z",
                "user_id": "ORG-1",
            }
        ]
        with self.assertRaises(ValueError):
            self.agent.analyze_events(events, "SX-001")

    def test_native_cloudtrail_mfa_used_no_with_policy(self):
        events = [
            {
                "eventID": "ct-mfa-1",
                "incident_id": "SX-001",
                "eventName": "ConsoleLogin",
                "eventTime": "2026-12-19T10:00:00Z",
                "eventSource": "signin.amazonaws.com",
                "userIdentity": {"userName": "ORG-104"},
                "sourceIPAddress": "198.51.100.20",
                "responseElements": {"ConsoleLogin": "Success"},
                "additionalEventData": {"MFAUsed": "No", "LoginTo": "https://console.aws.amazon.com"},
            }
        ]
        baseline = {"mfa_required_users": ["ORG-104"]}
        report = self.agent.analyze_events(events, "SX-001", baseline=baseline)
        self.assert_contract(report)
        mfa = [f for f in report["findings"] if "AUTH-006" in f["title"]]
        self.assertEqual(len(mfa), 1)
        self.assertIn("ct-mfa-1", mfa[0]["evidence_ids"])

    def test_native_cloudtrail_mfa_used_yes_not_flagged(self):
        events = [
            {
                "eventID": "ct-mfa-2",
                "incident_id": "SX-001",
                "eventName": "ConsoleLogin",
                "eventTime": "2026-12-19T10:00:00Z",
                "eventSource": "signin.amazonaws.com",
                "userIdentity": {"userName": "ORG-104"},
                "sourceIPAddress": "198.51.100.20",
                "responseElements": {"ConsoleLogin": "Success"},
                "additionalEventData": {"MFAUsed": "Yes"},
            }
        ]
        baseline = {"mfa_required_users": ["ORG-104"]}
        report = self.agent.analyze_events(events, "SX-001", baseline=baseline)
        self.assertFalse(any("AUTH-006" in f["title"] for f in report["findings"]))

    def test_native_cloudtrail_missing_additional_event_data_not_flagged(self):
        events = [
            {
                "eventID": "ct-mfa-3",
                "incident_id": "SX-001",
                "eventName": "ConsoleLogin",
                "eventTime": "2026-12-19T10:00:00Z",
                "eventSource": "signin.amazonaws.com",
                "userIdentity": {"userName": "ORG-104"},
                "sourceIPAddress": "198.51.100.20",
                "responseElements": {"ConsoleLogin": "Success"},
                # no additionalEventData
            }
        ]
        baseline = {"mfa_required_users": ["ORG-104"]}
        report = self.agent.analyze_events(events, "SX-001", baseline=baseline)
        self.assertFalse(any("AUTH-006" in f["title"] for f in report["findings"]))

    def test_native_cloudtrail_mfa_used_no_but_no_policy_not_flagged(self):
        events = [
            {
                "eventID": "ct-mfa-4",
                "incident_id": "SX-001",
                "eventName": "ConsoleLogin",
                "eventTime": "2026-12-19T10:00:00Z",
                "eventSource": "signin.amazonaws.com",
                "userIdentity": {"userName": "ORG-104"},
                "sourceIPAddress": "198.51.100.20",
                "responseElements": {"ConsoleLogin": "Success"},
                "additionalEventData": {"MFAUsed": "No"},
            }
        ]
        # No MFA policy/baseline
        report = self.agent.analyze_events(events, "SX-001", baseline={})
        self.assertFalse(any("AUTH-006" in f["title"] for f in report["findings"]))

    def test_cloud005_uses_dedicated_scoring_key_not_iam_permission(self):
        # Ensure DeleteDetector (CLOUD-005) does not contribute as cloud_permission_modification.
        agent = CyberThreatAnalyst()
        delete_detector_event = [make_cloud_event("EV-GD-SCORE", "2026-12-19T10:00:00Z", "DeleteDetector", resource="arn:aws:guardduty:us-east-1:123456789012:detector/abc")]
        iam_event = [make_cloud_event("EV-IAM-SCORE", "2026-12-19T10:00:00Z", "AttachRolePolicy", resource="arn:aws:iam::123456789012:role/ReliefAdmin")]

        gd_report = agent.analyze_events(delete_detector_event, "SX-001")
        iam_report = agent.analyze_events(iam_event, "SX-001")

        self.assertTrue(any("CLOUD-005" in f["title"] for f in gd_report["findings"]))
        self.assertTrue(any("CLOUD-002" in f["title"] for f in iam_report["findings"]))
        # Different scoring categories/weights should not be conflated; IAM permission weight is 28, monitoring config is 26.
        self.assertNotEqual(gd_report["risk_score"], iam_report["risk_score"])
        self.assertEqual(gd_report["risk_score"], 21)  # 26 * 0.82 confidence (1 event)
        self.assertEqual(iam_report["risk_score"], 24)  # 28 * 0.84 confidence (1 event)


if __name__ == "__main__":
    unittest.main()
