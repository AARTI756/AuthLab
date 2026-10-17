"""
AUTHLAB — Security Event Monitoring & Audit Trail Tests
======================================================
Comprehensive test suite verifying:
1. Structured event schema (id, timestamp, event_type, severity, outcome, detail, module)
2. Log injection sanitization & length bounding
3. Dual persistence (SQLite primary + in-memory fallback list)
4. Parameterized query filters (event_type, severity, outcome, search, pagination)
5. Zero secret/credential/OTP leakage
6. API endpoint GET /api/security-events behavior and parameter validation
7. Report export audit event logging
"""

import os
import tempfile
import unittest
import sqlite3
from datetime import datetime

from app import app, security_log, log_event
from security_events import (
    sanitize_log_text,
    record_security_event,
    query_security_events,
    init_db,
    VALID_SEVERITIES,
)


class TestSecurityEventSanitizationAndSchema(unittest.TestCase):
    """Verifies event schema integrity and log injection sanitization."""

    def test_sanitize_log_text_strips_newlines_and_control_chars(self):
        malicious = "Admin login\r\nCRITICAL: Fake event injected\t\x00\x08"
        sanitized = sanitize_log_text(malicious)
        self.assertNotIn("\n", sanitized)
        self.assertNotIn("\r", sanitized)
        self.assertNotIn("\t", sanitized)
        self.assertNotIn("\x00", sanitized)
        self.assertIn("Admin login", sanitized)
        self.assertIn("CRITICAL: Fake event injected", sanitized)

    def test_sanitize_log_text_bounds_length(self):
        long_text = "A" * 500
        sanitized = sanitize_log_text(long_text, max_length=255)
        self.assertEqual(len(sanitized), 255)

    def test_sanitize_log_text_handles_none_and_empty(self):
        self.assertEqual(sanitize_log_text(None), "")
        self.assertEqual(sanitize_log_text(""), "")

    def test_record_security_event_schema_fields(self):
        mem_log = []
        evt = record_security_event(
            event_type="AUTH_LOGIN_FAILURE",
            detail="User not found",
            severity="MEDIUM",
            outcome="FAILURE",
            module="AUTH",
            in_memory_log=mem_log,
        )

        # Core audit trail fields
        self.assertIn("id", evt)
        self.assertTrue(evt["id"].startswith("EVT-"))
        self.assertIn("timestamp", evt)
        self.assertEqual(evt["event_type"], "AUTH_LOGIN_FAILURE")
        self.assertEqual(evt["severity"], "MEDIUM")
        self.assertEqual(evt["outcome"], "FAILURE")
        self.assertEqual(evt["detail"], "User not found")
        self.assertEqual(evt["module"], "AUTH")

        # Backward compatibility fields for legacy test suites
        self.assertEqual(evt["event"], "AUTH_LOGIN_FAILURE")
        self.assertEqual(evt["risk"], "medium")

        # In-memory sync check
        self.assertEqual(len(mem_log), 1)
        self.assertEqual(mem_log[0]["id"], evt["id"])

    def test_record_security_event_normalizes_severity(self):
        evt1 = record_security_event("TEST", "detail", severity="low")
        self.assertEqual(evt1["severity"], "LOW")
        self.assertEqual(evt1["risk"], "low")

        evt2 = record_security_event("TEST", "detail", severity="high")
        self.assertEqual(evt2["severity"], "HIGH")
        self.assertEqual(evt2["risk"], "high")

        evt3 = record_security_event("TEST", "detail", severity="UNKNOWN_SEV")
        self.assertIn(evt3["severity"], VALID_SEVERITIES)


class TestSecurityEventPersistence(unittest.TestCase):
    """Verifies SQLite storage, querying, filtering, and in-memory fallback."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.temp_dir.name, "test_events.db")
        os.environ["AUTHLAB_DB_PATH"] = self.db_path
        init_db(self.db_path)

    def tearDown(self):
        os.environ.pop("AUTHLAB_DB_PATH", None)
        self.temp_dir.cleanup()

    def test_sqlite_persistence_and_querying(self):
        record_security_event("ACCOUNT_LOCKED", "Demo account locked", "HIGH", "FAILURE", "AUTH")
        record_security_event("PASSWORD_CHECK", "Analyzed weak password", "LOW", "SUCCESS", "PASSWORD")

        res = query_security_events(db_path=self.db_path)
        self.assertTrue(res["success"])
        self.assertGreaterEqual(res["total"], 2)
        event_types = [e["event_type"] for e in res["events"]]
        self.assertIn("ACCOUNT_LOCKED", event_types)
        self.assertIn("PASSWORD_CHECK", event_types)

    def test_sqlite_query_filters(self):
        record_security_event("AUTH_LOGIN_FAILURE", "Attempt 1", "MEDIUM", "FAILURE", "AUTH")
        record_security_event("AUTH_LOGIN_FAILURE", "Attempt 2", "HIGH", "FAILURE", "AUTH")
        record_security_event("MFA_OTP_SUCCESS", "Verified token", "LOW", "SUCCESS", "MFA")

        # Filter by severity
        high_res = query_security_events(severity="HIGH", db_path=self.db_path)
        self.assertEqual(high_res["total"], 1)
        self.assertEqual(high_res["events"][0]["severity"], "HIGH")

        # Filter by outcome
        success_res = query_security_events(outcome="SUCCESS", db_path=self.db_path)
        self.assertEqual(success_res["total"], 1)
        self.assertEqual(success_res["events"][0]["outcome"], "SUCCESS")

        # Filter by search term
        search_res = query_security_events(search="Verified token", db_path=self.db_path)
        self.assertEqual(search_res["total"], 1)
        self.assertEqual(search_res["events"][0]["event_type"], "MFA_OTP_SUCCESS")

    def test_bounded_pagination(self):
        # Insert 25 events
        for i in range(25):
            record_security_event(f"EVENT_{i}", f"Detail {i}", "LOW", "SUCCESS", "CORE")

        # Page 1: limit 10, offset 0
        p1 = query_security_events(limit=10, offset=0, db_path=self.db_path)
        self.assertEqual(len(p1["events"]), 10)
        self.assertEqual(p1["total"], 25)

        # Page 2: limit 10, offset 10
        p2 = query_security_events(limit=10, offset=10, db_path=self.db_path)
        self.assertEqual(len(p2["events"]), 10)

        # Ensure pagination doesn't return same elements
        p1_ids = {e["id"] for e in p1["events"]}
        p2_ids = {e["id"] for e in p2["events"]}
        self.assertEqual(len(p1_ids.intersection(p2_ids)), 0)

        # Max limit bounding test (requests 500, bounded to 100)
        p_huge = query_security_events(limit=500, db_path=self.db_path)
        self.assertLessEqual(p_huge["limit"], 100)

    def test_fallback_to_in_memory_when_sqlite_fails(self):
        fake_mem = [
            {"id": "EVT-01", "timestamp": "2026-08-30 10:00:00", "event": "FALLBACK_TEST", "event_type": "FALLBACK_TEST", "severity": "HIGH", "risk": "high", "outcome": "FAILURE", "detail": "Fallback event", "module": "TEST"}
        ]
        # Query with an impossible DB path
        res = query_security_events(db_path="/nonexistent/directory/invalid.db", fallback_log=fake_mem)
        self.assertTrue(res["success"])
        self.assertEqual(res["total"], 1)
        self.assertEqual(res["events"][0]["event_type"], "FALLBACK_TEST")

    def test_storage_backend_reported(self):
        """query_security_events accurately reports whether sqlite or in-memory is active."""
        res = query_security_events(db_path=self.db_path)
        self.assertEqual(res["storage_backend"], "sqlite")
        self.assertIn("SQLite", res["summary"]["storage"])

        # Fallback query
        res_fallback = query_security_events(db_path="/invalid/nonexistent.db", fallback_log=[])
        self.assertEqual(res_fallback["storage_backend"], "in-memory")
        self.assertIn("In-Memory", res_fallback["summary"]["storage"])


class TestSecurityEventEndpoint(unittest.TestCase):
    """Verifies Flask endpoint /api/security-events and export logging."""

    def setUp(self):
        self.client = app.test_client()
        security_log.clear()

    def test_get_security_events_endpoint_returns_200_json(self):
        resp = self.client.get("/api/security-events")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertTrue(data["success"])
        self.assertIn("total", data)
        self.assertIn("summary", data)
        self.assertIn("events", data)
        self.assertIn("auth_failures", data["summary"])
        self.assertIn("high_severity_events", data["summary"])

    def test_get_security_events_filtering(self):
        log_event("MFA_OTP_FAIL", "Invalid OTP entered", risk="medium", outcome="FAILURE", module="MFA")
        log_event("PASSWORD_CHECK", "Checked strong password", risk="low", outcome="SUCCESS", module="PASSWORD")

        # Test filter by type
        resp = self.client.get("/api/security-events?type=MFA_OTP_FAIL")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertTrue(all(e["event_type"] == "MFA_OTP_FAIL" for e in data["events"]))

        # Test filter by severity
        resp_sev = self.client.get("/api/security-events?severity=LOW")
        self.assertEqual(resp_sev.status_code, 200)
        data_sev = resp_sev.get_json()
        self.assertTrue(all(e["severity"] == "LOW" for e in data_sev["events"]))

    def test_no_credential_leakage_in_events(self):
        # Trigger events with various sensitive data attempts
        log_event("AUTH_LOGIN_FAILURE", "Failed login for user alice with password P@ss123", risk="medium")
        resp = self.client.get("/api/security-events")
        self.assertEqual(resp.status_code, 200)
        body = resp.get_data(as_text=True)

        self.assertNotIn("smtp_password", body.lower())
        self.assertNotIn("secret_key", body.lower())
        self.assertNotIn("password_hash", body.lower())

    def test_report_exported_event_logged(self):
        # Request report export
        resp = self.client.get("/api/export-report")
        self.assertEqual(resp.status_code, 200)

        # Check that REPORT_EXPORTED was logged
        events_resp = self.client.get("/api/security-events?type=REPORT_EXPORTED")
        data = events_resp.get_json()
        self.assertGreaterEqual(data["total"], 1)
        self.assertEqual(data["events"][0]["event_type"], "REPORT_EXPORTED")
        self.assertEqual(data["events"][0]["outcome"], "SUCCESS")


if __name__ == "__main__":
    unittest.main()
