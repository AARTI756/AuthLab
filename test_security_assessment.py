"""
AUTHLAB — Web Application Security Assessment Test Suite
=========================================================
Tests for the Web Application Security Assessment module:
  - GET /api/security-assessment schema, data types, and status values
  - Verification of individual assessment categories (Headers, Cookies, Error Handling,
    Protections, Input Validation)
  - Production vs Development environment awareness for HSTS and Secure cookies
  - Non-leakage of sensitive credentials, OTPs, or session secret keys
  - Backward compatibility of the plain-text /api/export-report endpoint
"""

import os
import unittest
from unittest.mock import patch, MagicMock

# Force development mode for base test client
os.environ["FLASK_ENV"] = "development"

from app import app, DEMO_ACCOUNTS, security_log
from security_assessment import (
    run_full_security_assessment,
    assess_http_security_headers,
    assess_session_cookie_security,
    assess_error_handling_and_debug,
    assess_rate_limiting_and_auth,
    assess_input_validation_and_sanitization
)


class TestSecurityAssessmentEndpoint(unittest.TestCase):
    """Test the /api/security-assessment endpoint and response contract."""

    def setUp(self):
        app.config["TESTING"] = True
        app.config["SECRET_KEY"] = "test-secret-key-for-assessment-suite"
        self.client = app.test_client()
        security_log.clear()

    def test_endpoint_returns_200_json(self):
        """GET /api/security-assessment returns HTTP 200 with JSON payload."""
        resp = self.client.get("/api/security-assessment")
        self.assertEqual(resp.status_code, 200)
        self.assertIn("application/json", resp.content_type)
        data = resp.get_json()
        self.assertTrue(data.get("success"))
        self.assertIn("summary", data)
        self.assertIn("findings", data)

    def test_schema_conformance_for_all_findings(self):
        """Every finding item strictly adheres to required standardized fields."""
        resp = self.client.get("/api/security-assessment")
        data = resp.get_json()
        findings = data["findings"]
        self.assertGreater(len(findings), 10, "Expected at least 10 security checks")

        required_keys = {
            "id", "title", "category", "status", "severity",
            "evidence", "description", "recommendation", "verification_method"
        }
        valid_statuses = {"PASS", "FAIL", "WARNING", "NOT_VERIFIED"}
        valid_severities = {"Critical", "High", "Medium", "Low", "Informational"}

        for f in findings:
            for k in required_keys:
                self.assertIn(k, f, f"Finding missing required field '{k}': {f}")
            self.assertIn(f["status"], valid_statuses, f"Invalid status in finding {f['id']}: {f['status']}")
            self.assertIn(f["severity"], valid_severities, f"Invalid severity in finding {f['id']}: {f['severity']}")
            self.assertIsInstance(f["evidence"], str)
            self.assertGreater(len(f["evidence"]), 0)

    def test_summary_tallies_match_findings(self):
        """Summary counts mathematically match the sum of individual finding statuses."""
        resp = self.client.get("/api/security-assessment")
        data = resp.get_json()
        s = data["summary"]
        findings = data["findings"]

        self.assertEqual(s["total"], len(findings))
        self.assertEqual(s["pass"], sum(1 for f in findings if f["status"] == "PASS"))
        self.assertEqual(s["fail"], sum(1 for f in findings if f["status"] == "FAIL"))
        self.assertEqual(s["warning"], sum(1 for f in findings if f["status"] == "WARNING"))
        self.assertEqual(s["not_verified"], sum(1 for f in findings if f["status"] == "NOT_VERIFIED"))
        self.assertGreaterEqual(s["score"], 0)
        self.assertLessEqual(s["score"], 100)

    def test_no_sensitive_secrets_leaked_in_assessment(self):
        """Assessment response must not contain real passwords, hashes, OTPs, or secret keys."""
        resp = self.client.get("/api/security-assessment")
        raw = resp.data.decode("utf-8", errors="replace").lower()
        self.assertNotIn("smtp_password", raw)
        self.assertNotIn("mfa_otp_hash", raw)
        self.assertNotIn("password_hash", raw)
        self.assertNotIn("scrypt:32768:", raw)


class TestSecurityAssessmentLogic(unittest.TestCase):
    """Directly test assessment categories under varied conditions."""

    def setUp(self):
        app.config["TESTING"] = True
        app.config["SECRET_KEY"] = "test-secret-key-32-chars-long-secure!!"
        self.client = app.test_client()

    def test_hsts_behavior_development_vs_production(self):
        """HSTS check reports informational pass in dev and verifies prod requirement."""
        # 1. Local development (is_production=False)
        findings_dev = assess_http_security_headers(app, client=self.client, is_production=False)
        hsts_dev = next(f for f in findings_dev if f["id"] == "SEC-HDR-02")
        self.assertEqual(hsts_dev["status"], "PASS")
        self.assertEqual(hsts_dev["severity"], "Informational")
        self.assertIn("local development", hsts_dev["evidence"].lower())

        # 2. Production (is_production=True) but header not added by dev test client
        findings_prod = assess_http_security_headers(app, client=self.client, is_production=True)
        hsts_prod = next(f for f in findings_prod if f["id"] == "SEC-HDR-02")
        self.assertIn(hsts_prod["status"], ("PASS", "FAIL"))

    def test_session_cookie_flags_development_vs_production(self):
        """Session cookie checks correctly flag development vs production HTTPS requirements."""
        # Development
        findings_dev = assess_session_cookie_security(app, is_production=False)
        sec_dev = next(f for f in findings_dev if f["id"] == "SEC-CK-03")
        self.assertEqual(sec_dev["status"], "PASS")
        self.assertEqual(sec_dev["severity"], "Informational")

        # HttpOnly and SameSite must pass
        httponly = next(f for f in findings_dev if f["id"] == "SEC-CK-01")
        self.assertEqual(httponly["status"], "PASS")
        samesite = next(f for f in findings_dev if f["id"] == "SEC-CK-02")
        self.assertEqual(samesite["status"], "PASS")

    def test_error_handling_and_debug_checks(self):
        """Error handling checks accurately verify exception filters and debug state."""
        findings = assess_error_handling_and_debug(app, client=self.client, is_production=False)
        err_filter = next(f for f in findings if f["id"] == "SEC-ERR-02")
        self.assertEqual(err_filter["status"], "PASS")

    def test_authentication_protections_checks(self):
        """Authentication hardening checks inspect rate limit, lockout, and OTP lifecycle."""
        findings = assess_rate_limiting_and_auth(app)
        ids = {f["id"] for f in findings}
        self.assertIn("SEC-AUTH-01", ids)
        self.assertIn("SEC-AUTH-02", ids)
        self.assertIn("SEC-AUTH-03", ids)
        self.assertIn("SEC-AUTH-04", ids)
        for f in findings:
            self.assertEqual(f["status"], "PASS")

    def test_input_validation_probes_safe(self):
        """Input validation probes execute non-destructively and confirm HTTP 400 enforcement."""
        findings = assess_input_validation_and_sanitization(client=self.client)
        inp_val = next(f for f in findings if f["id"] == "SEC-INP-01")
        self.assertEqual(inp_val["status"], "PASS")
        cred_filter = next(f for f in findings if f["id"] == "SEC-INP-02")
        self.assertEqual(cred_filter["status"], "PASS")


class TestSecurityAssessmentReportIntegration(unittest.TestCase):
    """Test that report export integrates security assessment findings seamlessly."""

    def setUp(self):
        app.config["TESTING"] = True
        app.config["SECRET_KEY"] = "test-secret-key-32-chars-long-secure!!"
        self.client = app.test_client()
        security_log.clear()

    def test_export_report_contains_web_security_assessment(self):
        """GET /api/export-report includes the WEB APPLICATION SECURITY ASSESSMENT section."""
        # Run assessment first to populate session
        self.client.get("/api/security-assessment")
        resp = self.client.get("/api/export-report")
        self.assertEqual(resp.status_code, 200)
        report_text = resp.data.decode("utf-8", errors="replace")

        self.assertIn("WEB APPLICATION SECURITY ASSESSMENT", report_text)
        self.assertIn("SEC-HDR-01", report_text)
        self.assertIn("SEC-CK-01", report_text)
        self.assertIn("SEC-AUTH-01", report_text)
        self.assertIn("Overall Score", report_text)


if __name__ == "__main__":
    unittest.main()
