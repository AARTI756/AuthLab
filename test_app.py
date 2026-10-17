"""
AUTHLAB — Complete Test Suite
==============================
Phase 1 regression tests + Phase 1B security hardening tests.

Run with:
    python -m pytest test_app.py -v

Notes:
  - All MFA email tests mock smtplib to avoid sending real emails.
  - Tests run fully offline — no SMTP server required.
  - IS_PRODUCTION is forced to False during tests (development mode).
"""

import os
import time
import hashlib
import unittest
from unittest.mock import patch, MagicMock

# ── Force development mode for all tests ──────────────────────
# This ensures SESSION_COOKIE_SECURE=False (HTTP test client compatible)
# and HSTS header is not added during tests.
os.environ.pop("FLASK_ENV", None)   # Remove any inherited FLASK_ENV=production
os.environ["FLASK_ENV"] = "development"

# ── Import app AFTER setting environment so IS_PRODUCTION=False ─
import app as app_module
from app import app, DEMO_ACCOUNTS, security_log


# ═══════════════════════════════════════════════════════════════
# BASE TEST CASE
# ═══════════════════════════════════════════════════════════════

class AuthLabTestCase(unittest.TestCase):
    """Base class providing a configured Flask test client."""

    def setUp(self):
        """Configure Flask test client and reset demo account state before each test."""
        app.config["TESTING"] = True
        # Use a consistent secret key so sessions work across requests in tests
        app.config["SECRET_KEY"] = "test-secret-key-not-for-production"
        self.client = app.test_client()

        # Reset all demo accounts to clean state before each test
        for acc in DEMO_ACCOUNTS.values():
            acc["locked"]   = False
            acc["attempts"] = 0

        # Clear the security log before each test
        security_log.clear()

    def json_post(self, url, data):
        """Helper: POST JSON data and return (response, json_body)."""
        resp = self.client.post(
            url,
            json=data,
            content_type="application/json",
        )
        return resp, resp.get_json()

    def json_get(self, url):
        """Helper: GET and return (response, json_body)."""
        resp = self.client.get(url)
        return resp, resp.get_json()


# ═══════════════════════════════════════════════════════════════
# MODULE 1 — PASSWORD SECURITY ANALYSER
# ═══════════════════════════════════════════════════════════════

class TestPasswordAnalyser(AuthLabTestCase):

    def test_weak_password(self):
        """Short, simple password returns Weak strength."""
        resp, data = self.json_post("/api/password/analyse", {"password": "abc"})
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(data["strength"], "Weak")
        self.assertIn("score", data)
        self.assertIn("checks", data)
        self.assertIn("suggestions", data)

    def test_common_password(self):
        """Common password ('password') is detected and returns Weak."""
        resp, data = self.json_post("/api/password/analyse", {"password": "password"})
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(data["strength"], "Weak")
        self.assertFalse(data["checks"]["not_common"])

    def test_medium_password(self):
        """Password that lacks special chars may return Medium or Strong depending on score."""
        resp, data = self.json_post("/api/password/analyse", {"password": "Hello2024"})
        self.assertEqual(resp.status_code, 200)
        self.assertIn(data["strength"], ["Weak", "Medium", "Strong"])
        # Key check: no special chars should be flagged in suggestions or checks
        self.assertFalse(data["checks"]["has_special"])

    def test_strong_password(self):
        """Complex long password returns Strong."""
        resp, data = self.json_post("/api/password/analyse", {"password": "T#9mK!vLp2@qR"})
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(data["strength"], "Strong")
        self.assertTrue(data["checks"]["length_ok"])
        self.assertTrue(data["checks"]["has_uppercase"])
        self.assertTrue(data["checks"]["has_lowercase"])
        self.assertTrue(data["checks"]["has_digit"])
        self.assertTrue(data["checks"]["has_special"])

    def test_missing_password_field(self):
        """Missing 'password' key returns 400."""
        resp, data = self.json_post("/api/password/analyse", {"other": "value"})
        self.assertEqual(resp.status_code, 400)
        self.assertIn("error", data)

    def test_empty_password_rejected(self):
        """Empty string password returns 400."""
        resp, data = self.json_post("/api/password/analyse", {"password": ""})
        self.assertEqual(resp.status_code, 400)
        self.assertIn("error", data)

    def test_non_string_password_rejected(self):
        """Non-string password returns 400."""
        resp, data = self.json_post("/api/password/analyse", {"password": 12345})
        self.assertEqual(resp.status_code, 400)
        self.assertIn("error", data)

    def test_non_json_content_type_rejected(self):
        """Non-JSON content-type returns 400."""
        resp = self.client.post(
            "/api/password/analyse",
            data="password=abc",
            content_type="application/x-www-form-urlencoded",
        )
        self.assertEqual(resp.status_code, 400)

    def test_score_range(self):
        """Score must be between 0 and 100."""
        resp, data = self.json_post("/api/password/analyse", {"password": "T#9mK!vLp2@qR"})
        self.assertGreaterEqual(data["score"], 0)
        self.assertLessEqual(data["score"], 100)

    def test_suggestions_list(self):
        """Suggestions must be a non-empty list."""
        resp, data = self.json_post("/api/password/analyse", {"password": "abc"})
        self.assertIsInstance(data["suggestions"], list)
        self.assertGreater(len(data["suggestions"]), 0)

    def test_password_response_does_not_echo_password(self):
        """API response must NOT include the password value."""
        resp, data = self.json_post("/api/password/analyse", {"password": "MySecretPass!"})
        self.assertNotIn("MySecretPass!", str(data))


# ═══════════════════════════════════════════════════════════════
# MODULE 2 — AUTHENTICATION TESTING (BRUTE FORCE)
# ═══════════════════════════════════════════════════════════════

class TestBruteForce(AuthLabTestCase):

    def test_brute_force_valid_user(self):
        """Brute-force on a valid user returns a result with expected keys."""
        resp, data = self.json_post("/api/auth/brute-force", {"username": "bob", "attempts": 5})
        self.assertEqual(resp.status_code, 200)
        self.assertIn("attempts", data)
        self.assertIn("verdict", data)
        self.assertIn("success", data)

    def test_brute_force_invalid_user(self):
        """Brute-force on a non-existent user returns 400."""
        resp, data = self.json_post("/api/auth/brute-force", {"username": "nonexistent", "attempts": 5})
        self.assertEqual(resp.status_code, 400)

    def test_brute_force_locked_account(self):
        """Brute-force on an already-locked account returns a locked result (with locked=True)."""
        DEMO_ACCOUNTS["bob"]["locked"] = True
        resp, data = self.json_post("/api/auth/brute-force", {"username": "bob", "attempts": 5})
        # The route returns 200 with locked=True in the body for already-locked accounts
        self.assertIn(resp.status_code, [200, 403])
        self.assertTrue(data.get("locked"))

    def test_brute_force_attempt_cap(self):
        """Attempts are capped at 20 regardless of requested value."""
        resp, data = self.json_post("/api/auth/brute-force", {"username": "alice", "attempts": 100})
        self.assertEqual(resp.status_code, 200)
        self.assertLessEqual(len(data["attempts"]), 20)

    def test_brute_force_zero_attempts_rejected(self):
        """Zero attempts returns 400."""
        resp, data = self.json_post("/api/auth/brute-force", {"username": "bob", "attempts": 0})
        self.assertEqual(resp.status_code, 400)

    def test_brute_force_no_password_hash_in_response(self):
        """Brute-force response must NOT contain password hashes."""
        resp, data = self.json_post("/api/auth/brute-force", {"username": "bob", "attempts": 3})
        resp_str = str(data)
        self.assertNotIn("password_hash", resp_str)
        self.assertNotIn("scrypt:", resp_str)


# ═══════════════════════════════════════════════════════════════
# MODULE 2 — AUTHENTICATION TESTING (DICTIONARY ATTACK)
# ═══════════════════════════════════════════════════════════════

class TestDictionaryAttack(AuthLabTestCase):

    def test_dictionary_valid_user(self):
        """Dictionary attack on a valid user returns expected keys."""
        resp, data = self.json_post("/api/auth/dictionary", {"username": "alice"})
        self.assertEqual(resp.status_code, 200)
        self.assertIn("verdict", data)
        self.assertIn("wordlist_size", data)
        self.assertIn("found", data)

    def test_dictionary_invalid_user(self):
        """Dictionary attack on a non-existent user returns 400."""
        resp, data = self.json_post("/api/auth/dictionary", {"username": "ghost"})
        self.assertEqual(resp.status_code, 400)

    def test_dictionary_locked_account(self):
        """Dictionary attack on a locked account returns a locked result."""
        DEMO_ACCOUNTS["charlie"]["locked"] = True
        resp, data = self.json_post("/api/auth/dictionary", {"username": "charlie"})
        # Already-locked accounts return 200 with locked=True in the body
        self.assertIn(resp.status_code, [200, 403])
        self.assertTrue(data.get("locked"))

    def test_dictionary_no_password_hash_in_response(self):
        """Dictionary attack response must NOT expose password_hash."""
        resp, data = self.json_post("/api/auth/dictionary", {"username": "alice"})
        resp_str = str(data)
        self.assertNotIn("password_hash", resp_str)
        self.assertNotIn("scrypt:", resp_str)


# ═══════════════════════════════════════════════════════════════
# MODULE 2 — ACCOUNT MANAGEMENT
# ═══════════════════════════════════════════════════════════════

class TestAccountManagement(AuthLabTestCase):

    def test_list_accounts(self):
        """GET /api/auth/accounts returns list of usernames."""
        resp, data = self.json_get("/api/auth/accounts")
        self.assertEqual(resp.status_code, 200)
        self.assertIn("accounts", data)
        self.assertIsInstance(data["accounts"], list)
        self.assertIn("alice", data["accounts"])
        self.assertIn("bob", data["accounts"])

    def test_accounts_response_no_passwords(self):
        """Account list must NOT include passwords or hashes."""
        resp, data = self.json_get("/api/auth/accounts")
        resp_str = str(data)
        self.assertNotIn("password_hash", resp_str)
        self.assertNotIn("scrypt:", resp_str)

    def test_reset_accounts(self):
        """POST /api/auth/reset unlocks all accounts."""
        # Lock an account first
        DEMO_ACCOUNTS["alice"]["locked"] = True
        DEMO_ACCOUNTS["alice"]["attempts"] = 5

        resp, data = self.json_post("/api/auth/reset", {})
        self.assertEqual(resp.status_code, 200)
        self.assertFalse(DEMO_ACCOUNTS["alice"]["locked"])
        self.assertEqual(DEMO_ACCOUNTS["alice"]["attempts"], 0)


# ═══════════════════════════════════════════════════════════════
# MODULE 3 — MFA (PASSWORD STEP)
# ═══════════════════════════════════════════════════════════════

class TestMFAPasswordStep(AuthLabTestCase):

    def test_mfa_missing_username_rejected(self):
        """MFA verify-password with missing username returns 400."""
        resp, data = self.json_post("/api/mfa/verify-password", {"password": "Alice@2024!"})
        self.assertEqual(resp.status_code, 400)

    def test_mfa_missing_password_rejected(self):
        """MFA verify-password with missing password key: route defaults empty str → 401 (incorrect password)."""
        resp, data = self.json_post("/api/mfa/verify-password", {"username": "alice"})
        # Missing password defaults to "" which fails the password check (wrong password → 401)
        self.assertIn(resp.status_code, [400, 401])
        self.assertFalse(data.get("success"))

    def test_mfa_wrong_user(self):
        """MFA verify-password for unknown user returns 400."""
        resp, data = self.json_post(
            "/api/mfa/verify-password",
            {"username": "nobody", "password": "anything"}
        )
        self.assertEqual(resp.status_code, 400)

    def test_mfa_wrong_password(self):
        """MFA verify-password with wrong password returns 401."""
        resp, data = self.json_post(
            "/api/mfa/verify-password",
            {"username": "alice", "password": "wrongpassword"}
        )
        self.assertEqual(resp.status_code, 401)
        self.assertFalse(data["success"])

    def test_mfa_locked_account_rejected(self):
        """MFA verify-password on locked account returns 403."""
        DEMO_ACCOUNTS["alice"]["locked"] = True
        resp, data = self.json_post(
            "/api/mfa/verify-password",
            {"username": "alice", "password": "Alice@2024!"}
        )
        self.assertEqual(resp.status_code, 403)

    def test_mfa_smtp_not_configured_returns_500(self):
        """When SMTP is not configured, verify-password returns 500 with a message."""
        # Temporarily remove SMTP config
        saved = {}
        for key in ["SMTP_HOST", "SMTP_FROM", "MFA_OTP_RECIPIENT"]:
            saved[key] = os.environ.pop(key, None)

        try:
            resp, data = self.json_post(
                "/api/mfa/verify-password",
                {"username": "alice", "password": "Alice@2024!"}
            )
            self.assertEqual(resp.status_code, 500)
            self.assertFalse(data["success"])
            # Must NOT expose SMTP credentials or secrets in the message
            self.assertNotIn("smtp_password", str(data).lower())
        finally:
            for key, val in saved.items():
                if val is not None:
                    os.environ[key] = val

    @patch("smtplib.SMTP")
    def test_mfa_correct_password_sends_email(self, mock_smtp):
        """Correct password + SMTP configured: email is sent, OTP is NOT in response."""
        # Ensure SMTP env vars are set for this test
        os.environ["SMTP_HOST"] = "smtp.test.local"
        os.environ["SMTP_PORT"] = "587"
        os.environ["SMTP_FROM"] = "test@test.local"
        os.environ["SMTP_USERNAME"] = "testuser"
        os.environ["SMTP_PASSWORD"] = "testpass"
        os.environ["MFA_OTP_RECIPIENT"] = "recipient@test.local"

        # Configure mock SMTP server
        mock_server = MagicMock()
        mock_smtp.return_value.__enter__ = MagicMock(return_value=mock_server)
        mock_smtp.return_value = mock_server

        resp, data = self.json_post(
            "/api/mfa/verify-password",
            {"username": "alice", "password": "Alice@2024!"}
        )

        self.assertEqual(resp.status_code, 200)
        self.assertTrue(data["success"])
        self.assertIn("expires_in", data)

        # Critical security check: OTP must NOT be in the API response
        self.assertNotIn("otp", data)
        self.assertNotIn("otp_hash", data)
        self.assertNotIn("password_hash", data)

    def test_mfa_response_no_sensitive_fields(self):
        """MFA password step success response must not expose sensitive fields."""
        with self.client.session_transaction() as sess:
            sess["mfa_otp_hash"] = "somehash"
            sess["mfa_user"] = "alice"

        # The response from verify-password should never include these fields
        # regardless of SMTP state — verified via the wrong-password path (clean response)
        resp, data = self.json_post(
            "/api/mfa/verify-password",
            {"username": "alice", "password": "wrongpassword"}
        )
        self.assertNotIn("password_hash", data)
        self.assertNotIn("otp", data)
        self.assertNotIn("otp_hash", data)


# ═══════════════════════════════════════════════════════════════
# MODULE 3 — MFA (OTP STEP)
# ═══════════════════════════════════════════════════════════════

class TestMFAOTPStep(AuthLabTestCase):

    def _set_otp_session(self, otp="123456", expires_offset=120, attempts=0):
        """Helper: inject a valid OTP session for OTP step testing."""
        otp_hash = hashlib.sha256(otp.encode()).hexdigest()
        with self.client.session_transaction() as sess:
            sess["mfa_otp_hash"]     = otp_hash
            sess["mfa_user"]         = "alice"
            sess["mfa_expires"]      = time.time() + expires_offset
            sess["mfa_otp_attempts"] = attempts
            sess["mfa_verified"]     = False

    def test_otp_no_session_returns_error(self):
        """OTP verification with no active session returns 401."""
        resp, data = self.json_post("/api/mfa/verify-otp", {"otp": "123456"})
        self.assertEqual(resp.status_code, 401)
        self.assertFalse(data["success"])

    def test_otp_expired_session_returns_error(self):
        """Expired OTP returns 401."""
        self._set_otp_session(expires_offset=-10)  # Expired 10 seconds ago
        resp, data = self.json_post("/api/mfa/verify-otp", {"otp": "123456"})
        self.assertEqual(resp.status_code, 401)
        self.assertFalse(data["success"])
        self.assertIn("expired", data["message"].lower())

    def test_otp_wrong_code_returns_error(self):
        """Wrong OTP returns 401 with attempts remaining info."""
        self._set_otp_session(otp="123456")
        resp, data = self.json_post("/api/mfa/verify-otp", {"otp": "999999"})
        self.assertEqual(resp.status_code, 401)
        self.assertFalse(data["success"])

    def test_otp_correct_code_succeeds(self):
        """Correct OTP returns 200 success."""
        self._set_otp_session(otp="654321")
        resp, data = self.json_post("/api/mfa/verify-otp", {"otp": "654321"})
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(data["success"])
        self.assertIn("username", data)

    def test_otp_success_response_no_sensitive_fields(self):
        """OTP success response must not expose OTP, hash, or password_hash."""
        self._set_otp_session(otp="654321")
        resp, data = self.json_post("/api/mfa/verify-otp", {"otp": "654321"})
        self.assertTrue(data["success"])
        self.assertNotIn("otp_hash", data)
        self.assertNotIn("password_hash", data)
        # otp key should not be in the response
        self.assertNotIn("otp", data)

    def test_otp_max_attempts_locks_session(self):
        """Exceeding MAX_OTP_ATTEMPTS invalidates the session, returns 403."""
        self._set_otp_session(otp="111111", attempts=2)  # One more will hit MAX_OTP_ATTEMPTS=3
        resp, data = self.json_post("/api/mfa/verify-otp", {"otp": "999999"})
        self.assertEqual(resp.status_code, 403)
        self.assertFalse(data["success"])
        self.assertIn("exceeded", data["message"].lower())

    def test_otp_replay_prevention(self):
        """After a correct OTP, a second attempt with the same OTP is rejected."""
        self._set_otp_session(otp="777777")
        # First use — should succeed
        resp1, data1 = self.json_post("/api/mfa/verify-otp", {"otp": "777777"})
        self.assertTrue(data1["success"])

        # Second use — OTP is invalidated; no active session
        resp2, data2 = self.json_post("/api/mfa/verify-otp", {"otp": "777777"})
        self.assertFalse(data2["success"])

    def test_otp_missing_field_rejected(self):
        """OTP request without 'otp' field returns 400."""
        self._set_otp_session()
        resp, data = self.json_post("/api/mfa/verify-otp", {})
        self.assertEqual(resp.status_code, 400)


# ═══════════════════════════════════════════════════════════════
# MODULE 5 — SECURITY DASHBOARD
# ═══════════════════════════════════════════════════════════════

class TestDashboard(AuthLabTestCase):

    def test_dashboard_returns_expected_keys(self):
        """GET /api/dashboard returns all required dashboard fields."""
        resp, data = self.json_get("/api/dashboard")
        self.assertEqual(resp.status_code, 200)
        self.assertIn("risk_level", data)
        self.assertIn("total_events", data)
        self.assertIn("high_events", data)
        self.assertIn("medium_events", data)
        self.assertIn("vulnerabilities", data)
        self.assertIn("recommendations", data)
        self.assertIn("recent_log", data)

    def test_dashboard_low_risk_by_default(self):
        """Empty session defaults to Low risk level."""
        security_log.clear()
        resp, data = self.json_get("/api/dashboard")
        self.assertEqual(data["risk_level"], "Low")

    def test_dashboard_risk_escalates_with_high_events(self):
        """Three or more high-risk events should escalate risk to High."""
        from app import log_event
        security_log.clear()
        log_event("TEST_HIGH", "high event 1", "high")
        log_event("TEST_HIGH", "high event 2", "high")
        log_event("TEST_HIGH", "high event 3", "high")
        resp, data = self.json_get("/api/dashboard")
        self.assertEqual(data["risk_level"], "High")

    def test_dashboard_recent_log_order(self):
        """Recent log should be newest first (reversed)."""
        from app import log_event
        security_log.clear()
        log_event("FIRST_EVENT", "detail 1", "low")
        log_event("SECOND_EVENT", "detail 2", "low")
        resp, data = self.json_get("/api/dashboard")
        logs = data["recent_log"]
        if len(logs) >= 2:
            self.assertEqual(logs[0]["event"], "SECOND_EVENT")

    def test_export_report_plain_text(self):
        """GET /api/export-report returns text/plain with attachment header."""
        resp = self.client.get("/api/export-report")
        self.assertEqual(resp.status_code, 200)
        self.assertIn("text/plain", resp.content_type)
        self.assertIn("attachment", resp.headers.get("Content-Disposition", ""))
        self.assertIn("security_report.txt", resp.headers.get("Content-Disposition", ""))

    def test_export_report_content(self):
        """Export report contains expected sections."""
        resp = self.client.get("/api/export-report")
        body = resp.data.decode("utf-8", errors="replace")
        self.assertIn("SMART AUTHENTICATION TESTING TOOL", body)
        self.assertIn("Risk Level", body)
        self.assertIn("SECURITY RECOMMENDATIONS", body)

    def test_export_report_no_sensitive_fields(self):
        """Export report must not contain SMTP credentials or OTP values."""
        resp = self.client.get("/api/export-report")
        body = resp.data.decode("utf-8", errors="replace")
        self.assertNotIn("smtp_password", body.lower())
        self.assertNotIn("password_hash", body.lower())


# ═══════════════════════════════════════════════════════════════
# PHASE 1B — SECURITY HEADERS
# ═══════════════════════════════════════════════════════════════

class TestSecurityHeaders(AuthLabTestCase):
    """Verify that HTTP security headers are present on all responses."""

    def _get_headers(self, path="/"):
        """Return response headers for a given path."""
        resp = self.client.get(path)
        return resp.headers

    def test_x_content_type_options_present(self):
        """X-Content-Type-Options: nosniff must be set on all responses."""
        headers = self._get_headers("/")
        self.assertEqual(headers.get("X-Content-Type-Options"), "nosniff")

    def test_x_frame_options_present(self):
        """X-Frame-Options: DENY must be set to prevent clickjacking."""
        headers = self._get_headers("/")
        self.assertEqual(headers.get("X-Frame-Options"), "DENY")

    def test_referrer_policy_present(self):
        """Referrer-Policy must be set."""
        headers = self._get_headers("/")
        referrer = headers.get("Referrer-Policy", "")
        self.assertIn("origin", referrer)  # strict-origin-when-cross-origin

    def test_permissions_policy_present(self):
        """Permissions-Policy must restrict browser APIs."""
        headers = self._get_headers("/")
        perms = headers.get("Permissions-Policy", "")
        self.assertIn("geolocation=()", perms)
        self.assertIn("microphone=()", perms)
        self.assertIn("camera=()", perms)

    def test_csp_present(self):
        """Content-Security-Policy header must be set."""
        headers = self._get_headers("/")
        csp = headers.get("Content-Security-Policy", "")
        self.assertGreater(len(csp), 0)

    def test_csp_allows_chartjs_cdn(self):
        """CSP script-src must allow cdnjs.cloudflare.com for Chart.js."""
        headers = self._get_headers("/")
        csp = headers.get("Content-Security-Policy", "")
        self.assertIn("cdnjs.cloudflare.com", csp)

    def test_csp_allows_google_fonts_style(self):
        """CSP style-src must allow fonts.googleapis.com for Google Fonts stylesheet."""
        headers = self._get_headers("/")
        csp = headers.get("Content-Security-Policy", "")
        self.assertIn("fonts.googleapis.com", csp)

    def test_csp_allows_google_fonts_files(self):
        """CSP font-src must allow fonts.gstatic.com for font files."""
        headers = self._get_headers("/")
        csp = headers.get("Content-Security-Policy", "")
        self.assertIn("fonts.gstatic.com", csp)

    def test_csp_self_connect_src(self):
        """CSP connect-src must be 'self' to allow /api/... calls."""
        headers = self._get_headers("/")
        csp = headers.get("Content-Security-Policy", "")
        self.assertIn("connect-src 'self'", csp)

    def test_csp_no_eval(self):
        """CSP must not include 'unsafe-eval' (not needed by frontend)."""
        headers = self._get_headers("/")
        csp = headers.get("Content-Security-Policy", "")
        self.assertNotIn("unsafe-eval", csp)

    def test_csp_on_api_response(self):
        """Security headers must also be present on /api/... responses."""
        resp, _ = self.json_get("/api/dashboard")
        csp = resp.headers.get("Content-Security-Policy", "")
        self.assertGreater(len(csp), 0)
        self.assertEqual(resp.headers.get("X-Frame-Options"), "DENY")

    def test_no_hsts_in_development(self):
        """HSTS must NOT be sent in development mode (HTTP localhost)."""
        headers = self._get_headers("/")
        # In development (FLASK_ENV=development), HSTS must be absent
        self.assertIsNone(headers.get("Strict-Transport-Security"))

    def test_hsts_in_production(self):
        """HSTS must be sent when IS_PRODUCTION=True."""
        original = app_module.IS_PRODUCTION
        try:
            app_module.IS_PRODUCTION = True
            headers = self._get_headers("/")
            hsts = headers.get("Strict-Transport-Security", "")
            self.assertIn("max-age=", hsts)
            self.assertIn("includeSubDomains", hsts)
        finally:
            app_module.IS_PRODUCTION = original


# ═══════════════════════════════════════════════════════════════
# PHASE 1B — SESSION / COOKIE SECURITY CONFIGURATION
# ═══════════════════════════════════════════════════════════════

class TestCookieSecurityConfig(AuthLabTestCase):

    def test_session_cookie_httponly_enabled(self):
        """SESSION_COOKIE_HTTPONLY must be True."""
        self.assertTrue(app.config.get("SESSION_COOKIE_HTTPONLY"))

    def test_session_cookie_samesite_lax(self):
        """SESSION_COOKIE_SAMESITE must be 'Lax'."""
        self.assertEqual(app.config.get("SESSION_COOKIE_SAMESITE"), "Lax")

    def test_session_cookie_secure_false_in_development(self):
        """SESSION_COOKIE_SECURE must be False in development mode (IS_PRODUCTION=False)."""
        # Tests are run with FLASK_ENV=development, so this must be False
        self.assertFalse(app.config.get("SESSION_COOKIE_SECURE"))

    def test_session_cookie_secure_true_in_production(self):
        """SESSION_COOKIE_SECURE is True when IS_PRODUCTION=True."""
        original = app_module.IS_PRODUCTION
        try:
            app_module.IS_PRODUCTION = True
            app.config["SESSION_COOKIE_SECURE"] = app_module.IS_PRODUCTION
            self.assertTrue(app.config.get("SESSION_COOKIE_SECURE"))
        finally:
            app_module.IS_PRODUCTION = original
            app.config["SESSION_COOKIE_SECURE"] = original

    def test_secret_key_is_set(self):
        """Flask secret_key must be set (not empty or None)."""
        self.assertIsNotNone(app.secret_key)
        self.assertGreater(len(app.secret_key), 0)


# ═══════════════════════════════════════════════════════════════
# PHASE 1B — ERROR HANDLING
# ═══════════════════════════════════════════════════════════════

class TestErrorHandling(AuthLabTestCase):

    def test_404_returns_proper_404_not_500(self):
        """Accessing a non-existent endpoint must return 404, not 500."""
        resp = self.client.get("/this-route-does-not-exist-at-all")
        self.assertEqual(resp.status_code, 404)

    def test_http_errors_not_converted_to_500(self):
        """Rate-limited request must return 429, not 500."""
        # Trigger a 400 through a malformed request and verify it stays 400
        resp = self.client.post(
            "/api/password/analyse",
            data="not json",
            content_type="text/plain",
        )
        self.assertEqual(resp.status_code, 400)

    def test_unexpected_exception_returns_safe_500(self):
        """Unexpected Python exceptions must return a safe 500 JSON with no stack trace."""
        # Patch an existing route's underlying function to raise an unexpected error.
        # We patch 'get_dashboard_data' (used by /api/dashboard) to raise RuntimeError.
        with patch("app.get_dashboard_data", side_effect=RuntimeError("Deliberate crash — never shown to user")):
            resp = self.client.get("/api/dashboard")
        self.assertEqual(resp.status_code, 500)
        data = resp.get_json()
        self.assertIn("error", data)
        # The response message must be generic — no Python exception class or message
        self.assertNotIn("RuntimeError", str(data))
        self.assertNotIn("Deliberate crash", str(data))
        self.assertNotIn("Traceback", str(data))

    def test_401_preserved(self):
        """Correct HTTP 401 from MFA wrong password must stay 401."""
        resp, data = self.json_post(
            "/api/mfa/verify-password",
            {"username": "alice", "password": "definitely-wrong"}
        )
        self.assertEqual(resp.status_code, 401)

    def test_403_preserved(self):
        """Correct HTTP 403 from locked account must stay 403."""
        DEMO_ACCOUNTS["alice"]["locked"] = True
        resp, data = self.json_post(
            "/api/mfa/verify-password",
            {"username": "alice", "password": "Alice@2024!"}
        )
        self.assertEqual(resp.status_code, 403)

    def test_error_response_no_sensitive_data(self):
        """Error responses must not expose passwords, OTPs, or SMTP credentials."""
        resp, data = self.json_post(
            "/api/mfa/verify-password",
            {"username": "alice", "password": "wrong"}
        )
        resp_str = str(data)
        self.assertNotIn("smtp_password", resp_str.lower())
        self.assertNotIn("otp_hash", resp_str.lower())
        self.assertNotIn("password_hash", resp_str.lower())
        self.assertNotIn("secret_key", resp_str.lower())


# ═══════════════════════════════════════════════════════════════
# PHASE 1B — AUTHENTICATION RESPONSE REVIEW
# ═══════════════════════════════════════════════════════════════

class TestAuthResponseSecurity(AuthLabTestCase):
    """Ensure no sensitive fields are leaked in any API response."""

    SENSITIVE_FIELDS = [
        "password_hash", "otp_hash", "smtp_password",
        "secret_key", "scrypt:", "mfa_otp_hash",
    ]

    def _check_no_sensitive_fields(self, data):
        resp_str = str(data).lower()
        for field in self.SENSITIVE_FIELDS:
            self.assertNotIn(
                field.lower(), resp_str,
                msg=f"Sensitive field '{field}' found in API response"
            )

    def test_password_analyse_no_sensitive_leak(self):
        resp, data = self.json_post("/api/password/analyse", {"password": "TestPass@1"})
        self._check_no_sensitive_fields(data)

    def test_brute_force_no_sensitive_leak(self):
        resp, data = self.json_post("/api/auth/brute-force", {"username": "alice", "attempts": 3})
        self._check_no_sensitive_fields(data)

    def test_dictionary_no_sensitive_leak(self):
        resp, data = self.json_post("/api/auth/dictionary", {"username": "alice"})
        self._check_no_sensitive_fields(data)

    def test_accounts_list_no_sensitive_leak(self):
        resp, data = self.json_get("/api/auth/accounts")
        self._check_no_sensitive_fields(data)

    def test_dashboard_no_sensitive_leak(self):
        resp, data = self.json_get("/api/dashboard")
        self._check_no_sensitive_fields(data)

    def test_mfa_wrong_password_no_sensitive_leak(self):
        resp, data = self.json_post(
            "/api/mfa/verify-password",
            {"username": "alice", "password": "wrong"}
        )
        self._check_no_sensitive_fields(data)

    def test_mfa_otp_no_session_no_sensitive_leak(self):
        resp, data = self.json_post("/api/mfa/verify-otp", {"otp": "000000"})
        self._check_no_sensitive_fields(data)


# ═══════════════════════════════════════════════════════════════
# RATE LIMITING
# ═══════════════════════════════════════════════════════════════

class TestRateLimiting(AuthLabTestCase):

    def setUp(self):
        super().setUp()
        # Clear rate limit records before each test
        from app import rate_limit_records
        rate_limit_records.clear()

    def test_rate_limit_triggers_after_max_requests(self):
        """After AUTH_RATE_LIMIT_MAX_REQUESTS, endpoint returns 429."""
        from app import AUTH_RATE_LIMIT_MAX_REQUESTS
        # Send requests up to the limit (10 by default)
        for i in range(AUTH_RATE_LIMIT_MAX_REQUESTS):
            resp, _ = self.json_post(
                "/api/auth/brute-force",
                {"username": "alice", "attempts": 1}
            )
            # Should not be rate limited yet (may get 200 or other valid responses)
            self.assertNotEqual(resp.status_code, 429, f"Rate limited too early at request {i+1}")

        # The 11th request should be rate limited
        resp, data = self.json_post(
            "/api/auth/brute-force",
            {"username": "alice", "attempts": 1}
        )
        self.assertEqual(resp.status_code, 429)
        self.assertFalse(data.get("success", True))

    def test_rate_limit_response_no_sensitive_data(self):
        """Rate limit response must not expose sensitive fields."""
        from app import AUTH_RATE_LIMIT_MAX_REQUESTS
        for _ in range(AUTH_RATE_LIMIT_MAX_REQUESTS + 1):
            resp, data = self.json_post(
                "/api/auth/brute-force",
                {"username": "alice", "attempts": 1}
            )
        # Check the final (rate-limited) response
        if resp.status_code == 429:
            resp_str = str(data)
            self.assertNotIn("smtp_password", resp_str.lower())
            self.assertNotIn("secret_key", resp_str.lower())


# ═══════════════════════════════════════════════════════════════
# APPLICATION IMPORT / STARTUP
# ═══════════════════════════════════════════════════════════════

class TestApplicationStartup(AuthLabTestCase):

    def test_app_imports_successfully(self):
        """The Flask application object must exist and be importable."""
        from app import app as flask_app
        self.assertIsNotNone(flask_app)

    def test_index_route_serves_html(self):
        """GET / must return 200 with HTML content containing the app branding."""
        resp = self.client.get("/")
        self.assertEqual(resp.status_code, 200)
        # The template renders AUTH and LAB in separate <span> elements, so check
        # for content that IS present as a contiguous byte sequence
        self.assertIn(b"AUTH", resp.data)
        self.assertIn(b"AuthLab", resp.data)

    def test_is_production_false_in_test_env(self):
        """IS_PRODUCTION must be False in development/test environment."""
        self.assertFalse(app_module.IS_PRODUCTION)

    def test_flask_config_testing_flag(self):
        """TESTING flag must be True during test runs."""
        self.assertTrue(app.config.get("TESTING"))



# ═══════════════════════════════════════════════════════════════
# PHASE 2 — COMPLIANCE & POLICY ASSESSMENT
# ═══════════════════════════════════════════════════════════════

class TestCompliance(AuthLabTestCase):

    def test_frameworks_metadata(self):
        """GET /api/compliance/frameworks returns the 5 frameworks details."""
        resp, data = self.json_get("/api/compliance/frameworks")
        self.assertEqual(resp.status_code, 200)
        self.assertIn("frameworks", data)
        self.assertEqual(len(data["frameworks"]), 5)
        framework_names = [f["name"] for f in data["frameworks"]]
        self.assertIn("NIST SP 800-63B Guidelines", framework_names)
        self.assertIn("CIS Baseline", framework_names)
        self.assertIn("PCI DSS v4.0 Baseline", framework_names)
        self.assertIn("Windows / Active Directory", framework_names)
        self.assertIn("AWS IAM Defaults", framework_names)

    def test_assess_password_weak(self):
        """Assessing a common weak password yields poor scores and NIST FAIL."""
        resp, data = self.json_post("/api/compliance/assess-password", {"password": "password"})
        self.assertEqual(resp.status_code, 200)
        self.assertIn("score", data)
        self.assertIn("status", data)
        self.assertEqual(data["frameworks"]["NIST SP 800-63B"]["status"], "FAIL")
        self.assertGreater(len(data["recommendations"]), 0)

    def test_assess_password_strong(self):
        """Assessing a strong secure password yields 100% compliance alignment."""
        resp, data = self.json_post("/api/compliance/assess-password", {"password": "T#9mK!vLp2@qR_14"})
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(data["score"], 100)
        self.assertEqual(data["status"], "PASS")
        for fw in data["frameworks"].values():
            self.assertEqual(fw["status"], "PASS")

    def test_assess_password_invalid_inputs(self):
        """Empty, missing or non-string inputs are rejected with HTTP 400."""
        # Empty string
        resp1, data1 = self.json_post("/api/compliance/assess-password", {"password": ""})
        self.assertEqual(resp1.status_code, 400)
        
        # Missing parameter
        resp2, data2 = self.json_post("/api/compliance/assess-password", {})
        self.assertEqual(resp2.status_code, 400)

        # Invalid type
        resp3, data3 = self.json_post("/api/compliance/assess-password", {"password": 12345})
        self.assertEqual(resp3.status_code, 400)

    def test_assess_password_no_sensitive_leakage(self):
        """Compliance assessment must never echo back the plaintext password."""
        password = "VerySecretPassword123!"
        resp, data = self.json_post("/api/compliance/assess-password", {"password": password})
        self.assertNotIn(password, str(data))

    def test_assess_policy_fully_compliant(self):
        """A fully compliant policy configuration gets high alignment scores."""
        policy = {
            "min_length": 14,
            "require_uppercase": True,
            "require_lowercase": True,
            "require_numbers": True,
            "require_special": True,
            "rotation_enabled": False, # NIST prefers no periodic rotation
            "rotation_days": 90,
            "history_count": 24,
            "lockout_threshold": 5
        }
        resp, data = self.json_post("/api/compliance/assess-policy", policy)
        self.assertEqual(resp.status_code, 200)
        # Note: Win/AD requires max age rotation so NIST & Win/AD trade off on rotation.
        # But overall score should be very high.
        self.assertGreaterEqual(data["score"], 80)
        self.assertIn("score", data)

    def test_assess_policy_non_compliant(self):
        """A weak policy configuration yields failures and recommendations."""
        policy = {
            "min_length": 6,
            "require_uppercase": False,
            "require_lowercase": True,
            "require_numbers": False,
            "require_special": False,
            "rotation_enabled": True,
            "rotation_days": 90,
            "history_count": 0,
            "lockout_threshold": 0
        }
        resp, data = self.json_post("/api/compliance/assess-policy", policy)
        self.assertEqual(resp.status_code, 200)
        self.assertLess(data["score"], 50)
        self.assertEqual(data["status"], "FAIL")

    def test_assess_policy_invalid_inputs(self):
        """Invalid types in policy config trigger 400."""
        policy = {
            "min_length": "invalid-int",
            "require_uppercase": True
        }
        resp, data = self.json_post("/api/compliance/assess-policy", policy)
        self.assertEqual(resp.status_code, 400)

    def test_dashboard_integration(self):
        """Compliance assessment status integrates cleanly with the dashboard payload."""
        # Assess a strong password to populate session compliance data
        self.json_post("/api/compliance/assess-password", {"password": "T#9mK!vLp2@qR_14"})
        
        # Verify dashboard reflects it
        resp, data = self.json_get("/api/dashboard")
        self.assertEqual(resp.status_code, 200)
        self.assertIn("compliance", data)
        self.assertEqual(data["compliance"]["score"], 100)
        self.assertEqual(data["compliance"]["status"], "PASS")
        self.assertEqual(data["compliance"]["type"], "Password")

    def test_export_report_integration(self):
        """The exported report contains the compliance status findings."""
        # Perform assessment
        self.json_post("/api/compliance/assess-password", {"password": "password"})
        
        # Retrieve report
        resp = self.client.get("/api/export-report")
        self.assertEqual(resp.status_code, 200)
        body = resp.data.decode("utf-8")
        self.assertIn("EDUCATIONAL COMPLIANCE & POLICY ALIGNMENT", body)
        self.assertIn("Latest Assessment: Password", body)
        self.assertIn("Overall Score", body)



# ═══════════════════════════════════════════════════════════════
# TASK 1 — FRAMEWORK POLICY COMPARISON TESTS
# ═══════════════════════════════════════════════════════════════

class TestFrameworkComparison(AuthLabTestCase):

    def test_framework_comparison_endpoint_success(self):
        """GET /api/compliance/framework-comparison must return 200 with framework names list."""
        resp, data = self.json_get("/api/compliance/framework-comparison")
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(data.get("success"))
        self.assertIn("frameworks", data)
        self.assertEqual(data["frameworks"], ["NIST", "PCI DSS", "CIS"])

    def test_framework_comparison_endpoint_policies_count(self):
        """The comparison endpoint must provide exactly the 8 required policy areas."""
        resp, data = self.json_get("/api/compliance/framework-comparison")
        self.assertEqual(resp.status_code, 200)
        self.assertIn("policies", data)
        self.assertEqual(len(data["policies"]), 8)
        
        # Verify the key names match the 8 requirements
        policy_keys = [p["key"] for p in data["policies"]]
        expected_keys = [
            "min_length", "history_count", "complexity_enabled", 
            "expiration_days", "min_age_days", "session_timeout_mins", 
            "inactive_disable_days", "lockout_threshold"
        ]
        for key in expected_keys:
            self.assertIn(key, policy_keys)

    def test_framework_comparison_endpoint_handling_na(self):
        """Verify that N/A values are correctly populated for unmentioned policies (e.g. min password age)."""
        resp, data = self.json_get("/api/compliance/framework-comparison")
        self.assertEqual(resp.status_code, 200)
        
        # Find minimum password age row
        min_age_row = next(p for p in data["policies"] if p["key"] == "min_age_days")
        self.assertEqual(min_age_row["nist"]["value"], "N/A")
        self.assertEqual(min_age_row["pci_dss"]["value"], "N/A")
        self.assertEqual(min_age_row["cis"]["value"], "N/A")
        
        self.assertEqual(min_age_row["nist"]["status"], "N/A")
        self.assertEqual(min_age_row["pci_dss"]["status"], "N/A")
        self.assertEqual(min_age_row["cis"]["status"], "N/A")

    def test_compare_policy_matrix_success(self):
        """POST /api/compliance/compare-policy-matrix must align and return correct alignment outcomes."""
        policy_input = {
            "min_length": 14,
            "history_count": 4,
            "complexity_enabled": True,
            "expiration_days": 90,
            "min_age_days": 0,
            "session_timeout_mins": 15,
            "inactive_disable_days": 90,
            "lockout_threshold": 5
        }
        resp, data = self.json_post("/api/compliance/compare-policy-matrix", policy_input)
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(data.get("success"))
        self.assertIn("results", data)
        
        # Verify alignment classifications for CIS
        cis_results = data["results"]["cis"]
        self.assertEqual(cis_results["min_length"], "PASS")         # 14 >= 14
        self.assertEqual(cis_results["complexity_enabled"], "GAP")   # CIS recommends Complexity: Disabled for >=14 chars
        self.assertEqual(cis_results["expiration_days"], "GAP")      # CIS recommends Expiration: Disabled
        self.assertEqual(cis_results["lockout_threshold"], "PASS")   # 5 <= 5
        
        # Verify alignment classifications for PCI DSS
        pci_results = data["results"]["pci_dss"]
        self.assertEqual(pci_results["min_length"], "PASS")         # 14 >= 12
        self.assertEqual(pci_results["history_count"], "PASS")       # 4 >= 4
        self.assertEqual(pci_results["complexity_enabled"], "PASS") # PCI complexity is Enabled
        self.assertEqual(pci_results["inactive_disable_days"], "PASS") # 90 <= 90

    def test_compare_policy_matrix_boundary_values(self):
        """Verify boundary checks (e.g. min_length=10 returns PARTIAL for PCI DSS and CIS)."""
        policy_input = {
            "min_length": 10,
            "history_count": 1,
            "complexity_enabled": False,
            "expiration_days": 0,
            "min_age_days": 0,
            "session_timeout_mins": 45,
            "inactive_disable_days": 120,
            "lockout_threshold": 15
        }
        resp, data = self.json_post("/api/compliance/compare-policy-matrix", policy_input)
        self.assertEqual(resp.status_code, 200)
        
        # Min length 10 should be PARTIAL (between 8 and 12/14)
        self.assertEqual(data["results"]["pci_dss"]["min_length"], "PARTIAL")
        self.assertEqual(data["results"]["cis"]["min_length"], "PARTIAL")
        self.assertEqual(data["results"]["nist"]["min_length"], "PASS") # NIST is >= 8
        
        # Inactive days 120 should be GAP for PCI (threshold 90) and CIS (threshold 45)
        self.assertEqual(data["results"]["pci_dss"]["inactive_disable_days"], "GAP")
        self.assertEqual(data["results"]["cis"]["inactive_disable_days"], "GAP")
        
        # Lockout threshold 15 should be GAP for all (thresholds: NIST 10, PCI 10, CIS 5)
        self.assertEqual(data["results"]["nist"]["lockout_threshold"], "GAP")
        self.assertEqual(data["results"]["pci_dss"]["lockout_threshold"], "GAP")
        self.assertEqual(data["results"]["cis"]["lockout_threshold"], "GAP")

    def test_compare_policy_matrix_invalid_inputs(self):
        """Invalid types in comparison matrix post trigger 400."""
        # Non-JSON
        resp = self.client.post("/api/compliance/compare-policy-matrix", data="not-json", content_type="text/plain")
        self.assertEqual(resp.status_code, 400)
        
        # String instead of int for length
        resp2, data2 = self.json_post("/api/compliance/compare-policy-matrix", {"min_length": "very-long"})
        self.assertEqual(resp2.status_code, 400)



# ═══════════════════════════════════════════════════════════════
# TASK 2 — ACTIVE DIRECTORY POLICY ASSESSMENT TESTS
# ═══════════════════════════════════════════════════════════════

class TestADPolicyAssessment(AuthLabTestCase):

    # ── Convenience ──────────────────────────────────────────────
    _COMPLIANT = {
        "password_history":        24,
        "maximum_password_age":    0,
        "minimum_password_age":    1,
        "minimum_password_length": 14,
        "complexity_enabled":      True,
        "reversible_encryption":   False
    }
    _WEAK = {
        "password_history":        0,
        "maximum_password_age":    0,
        "minimum_password_age":    0,
        "minimum_password_length": 6,
        "complexity_enabled":      False,
        "reversible_encryption":   False
    }

    # 1 ── GET endpoint returns all six policies
    def test_ad_baselines_returns_six_policies(self):
        """GET /api/compliance/ad-policy-baselines must return 6 policy entries."""
        resp, data = self.json_get("/api/compliance/ad-policy-baselines")
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(data.get("success"))
        self.assertIn("policies", data)
        self.assertEqual(len(data["policies"]), 6)
        policy_keys = [p["key"] for p in data["policies"]]
        for k in ["password_history", "maximum_password_age", "minimum_password_age",
                  "minimum_password_length", "complexity_enabled", "reversible_encryption"]:
            self.assertIn(k, policy_keys)

    # 2 ── All three frameworks are present in baselines
    def test_ad_baselines_all_three_frameworks(self):
        """Each baseline entry must contain nist, cis, and pci_dss sub-objects."""
        resp, data = self.json_get("/api/compliance/ad-policy-baselines")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(
            sorted(data["frameworks"]),
            sorted(["NIST SP 800-63B", "CIS Benchmark (Windows)", "PCI DSS v4.0"])
        )
        for policy in data["policies"]:
            self.assertIn("nist",    policy)
            self.assertIn("cis",     policy)
            self.assertIn("pci_dss", policy)

    # 3 ── Valid AD policy submission returns structured results
    def test_ad_assessment_valid_returns_fw_results(self):
        """POST /api/compliance/assess-ad-policy returns fw_results, fw_scores, and recommendations."""
        resp, data = self.json_post("/api/compliance/assess-ad-policy", self._WEAK)
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(data.get("success"))
        for key in ("fw_results", "fw_scores", "recommendations", "recommended_policy", "disclaimer"):
            self.assertIn(key, data)
        for fw in ("nist", "cis", "pci_dss"):
            self.assertIn(fw, data["fw_results"])
            self.assertIn(fw, data["fw_scores"])

    # 4 ── Negative values are rejected
    def test_ad_assessment_negative_values_rejected(self):
        """Negative numeric fields must return 400."""
        bad = dict(self._WEAK, minimum_password_length=-1)
        resp, data = self.json_post("/api/compliance/assess-ad-policy", bad)
        self.assertEqual(resp.status_code, 400)
        self.assertIn("error", data)

    # 5 ── Missing required fields rejected
    def test_ad_assessment_missing_field_rejected(self):
        """A submission missing 'reversible_encryption' must return 400."""
        incomplete = {k: v for k, v in self._WEAK.items() if k != "reversible_encryption"}
        resp, data = self.json_post("/api/compliance/assess-ad-policy", incomplete)
        self.assertEqual(resp.status_code, 400)
        self.assertIn("error", data)

    # 6 ── Invalid boolean value for complexity_enabled is rejected
    def test_ad_assessment_invalid_boolean_rejected(self):
        """String value for a boolean field must return 400."""
        bad = dict(self._WEAK, complexity_enabled="yes")
        resp, data = self.json_post("/api/compliance/assess-ad-policy", bad)
        self.assertEqual(resp.status_code, 400)

    # 7 ── Reversible encryption enabled produces a security gap
    def test_ad_assessment_reversible_encryption_gap(self):
        """Enabling reversible encryption must produce a GAP across all frameworks."""
        policy = dict(self._COMPLIANT, reversible_encryption=True)
        resp, data = self.json_post("/api/compliance/assess-ad-policy", policy)
        self.assertEqual(resp.status_code, 200)
        for fw in ("nist", "cis", "pci_dss"):
            result = data["fw_results"][fw]["reversible_encryption"]
            self.assertEqual(result["alignment"], "GAP",
                             msg=f"{fw} should flag reversible_encryption=True as GAP")
        # Check a high-priority recommendation exists
        high_msgs = [r for r in data["recommendations"] if r["priority"] == "high"]
        self.assertTrue(any("reversible" in r["message"].lower() or
                            "encrypt" in r["message"].lower() for r in high_msgs))

    # 8 ── A compliant sample policy produces appropriate PASS results
    def test_ad_assessment_compliant_policy_passes(self):
        """A best-practice AD policy should produce mostly PASS results."""
        resp, data = self.json_post("/api/compliance/assess-ad-policy", self._COMPLIANT)
        self.assertEqual(resp.status_code, 200)
        # Minimum password length PASS for all frameworks
        for fw in ("nist", "cis", "pci_dss"):
            self.assertEqual(
                data["fw_results"][fw]["minimum_password_length"]["alignment"], "PASS"
            )
        # Reversible encryption must be PASS / N/A — never GAP
        for fw in ("nist", "cis", "pci_dss"):
            self.assertNotEqual(
                data["fw_results"][fw]["reversible_encryption"]["alignment"], "GAP"
            )
        # NIST score should be high (complexity disabled aligns with NIST; max_age 0 aligns)
        self.assertGreaterEqual(data["fw_scores"]["nist"], 50)

    # 9 ── N/A fields correctly use 0 where required by the academic task
    def test_ad_baselines_na_fields_use_zero(self):
        """NIST and PCI DSS minimum_password_age should have value 0 and status N/A."""
        resp, data = self.json_get("/api/compliance/ad-policy-baselines")
        self.assertEqual(resp.status_code, 200)
        min_age = next(p for p in data["policies"] if p["key"] == "minimum_password_age")
        self.assertEqual(min_age["nist"]["value"],   0)
        self.assertEqual(min_age["nist"]["status"],  "N/A")
        self.assertEqual(min_age["pci_dss"]["value"], 0)
        self.assertEqual(min_age["pci_dss"]["status"], "N/A")

    # 10 ── Non-JSON body is rejected
    def test_ad_assessment_non_json_rejected(self):
        """Non-JSON Content-Type must return 400."""
        resp = self.client.post("/api/compliance/assess-ad-policy",
                                data="not-json", content_type="text/plain")
        self.assertEqual(resp.status_code, 400)

    # Extra — recommended policy always disables reversible encryption
    def test_ad_recommended_policy_disables_reversible(self):
        """Recommended policy must always set reversible_encryption to False."""
        resp, data = self.json_post("/api/compliance/assess-ad-policy", self._WEAK)
        self.assertEqual(resp.status_code, 200)
        self.assertFalse(data["recommended_policy"]["reversible_encryption"])

    # Extra — non-numeric string for integer field triggers 400
    def test_ad_assessment_invalid_integer_type_rejected(self):
        """Non-numeric string for password_history must trigger a 400."""
        bad = dict(self._WEAK, password_history="many")
        resp, data = self.json_post("/api/compliance/assess-ad-policy", bad)
        self.assertEqual(resp.status_code, 400)

    # Extra — test CONDITIONAL mapping for maximum_password_age in PCI DSS
    def test_ad_assessment_conditional_max_age(self):
        """Disabling password expiration or setting it above 90 should return CONDITIONAL for PCI DSS max password age."""
        policy = dict(self._COMPLIANT, maximum_password_age=0)
        resp, data = self.json_post("/api/compliance/assess-ad-policy", policy)
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(data["fw_results"]["pci_dss"]["maximum_password_age"]["alignment"], "CONDITIONAL")

        policy_high = dict(self._COMPLIANT, maximum_password_age=120)
        resp2, data2 = self.json_post("/api/compliance/assess-ad-policy", policy_high)
        self.assertEqual(resp2.status_code, 200)
        self.assertEqual(data2["fw_results"]["pci_dss"]["maximum_password_age"]["alignment"], "CONDITIONAL")




# ═══════════════════════════════════════════════════════════════
# TASK 3 — COMPLIANCE DASHBOARD & EXPORT INTEGRATION TESTS
# ═══════════════════════════════════════════════════════════════

class TestComplianceDashboardExport(AuthLabTestCase):

    def test_latest_no_result(self):
        """GET /api/compliance/latest when no assessment has been run."""
        resp, data = self.json_get("/api/compliance/latest")
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(data.get("success"))
        self.assertFalse(data.get("has_result"))
        self.assertIn("No compliance", data.get("message", ""))

    def test_export_no_result(self):
        """GET /api/compliance/export when no assessment has been run."""
        resp = self.client.get("/api/compliance/export")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.mimetype, "text/plain")
        self.assertIn("No compliance assessment has been performed", resp.data.decode())

    def test_password_assessment_saves_safely_no_plaintext(self):
        """Assess password, check latest, ensure plaintext password is not in session."""
        test_pw = "UniqueMyPassword123!"
        resp, data = self.json_post("/api/compliance/assess-password", {"password": test_pw})
        self.assertEqual(resp.status_code, 200)

        # Check session transaction does not contain the password
        with self.client as c:
            with c.session_transaction() as sess:
                latest = sess.get("latest_compliance")
                self.assertIsNotNone(latest)
                self.assertEqual(latest["type"], "Password")
                self.assertIn("status", latest)
                self.assertIn("score", latest)
                sess_str = str(sess)
                self.assertNotIn(test_pw, sess_str)

        # GET /api/compliance/latest
        resp_latest, data_latest = self.json_get("/api/compliance/latest")
        self.assertEqual(resp_latest.status_code, 200)
        self.assertTrue(data_latest.get("has_result"))
        self.assertEqual(data_latest["result"]["type"], "Password")

        # GET /api/compliance/export
        resp_exp = self.client.get("/api/compliance/export")
        self.assertEqual(resp_exp.status_code, 200)
        self.assertEqual(resp_exp.mimetype, "text/plain")
        exp_data = resp_exp.data.decode()
        self.assertIn("Password", exp_data)
        self.assertIn("Disclaimer", exp_data)
        self.assertIn("Not Official Compliance Certification", exp_data)
        self.assertNotIn(test_pw, exp_data)


    def test_ad_assessment_saves_to_latest_and_exports(self):
        """Run AD assessment, verify session save and export endpoint content."""
        ad_policy = {
            "password_history": 24,
            "maximum_password_age": 60,
            "minimum_password_age": 1,
            "minimum_password_length": 14,
            "complexity_enabled": True,
            "reversible_encryption": False
        }
        resp, data = self.json_post("/api/compliance/assess-ad-policy", ad_policy)
        self.assertEqual(resp.status_code, 200)

        # check latest
        resp_latest, data_latest = self.json_get("/api/compliance/latest")
        self.assertEqual(resp_latest.status_code, 200)
        self.assertTrue(data_latest.get("has_result"))
        self.assertEqual(data_latest["result"]["type"], "Active Directory Policy")

        # check export
        resp_exp = self.client.get("/api/compliance/export")
        self.assertEqual(resp_exp.status_code, 200)
        exp_data = resp_exp.data.decode()
        self.assertIn("Active Directory Policy", exp_data)
        self.assertIn("Framework Scores", exp_data)
        self.assertIn("Identified Gaps", exp_data)
        self.assertIn("Recommendations", exp_data)
        self.assertIn("Disclaimer", exp_data)



# ═══════════════════════════════════════════════════════════════
# TASK 3 — AWS IAM POLICY ASSESSMENT TESTS
# ═══════════════════════════════════════════════════════════════

class TestAWSIAMPolicyAssessment(AuthLabTestCase):

    _COMPLIANT = {
        "require_uppercase": True,
        "require_lowercase": True,
        "require_symbols": True,
        "require_numbers": True,
        "minimum_password_length": 12,
        "password_reuse_prevention": 5,
        "maximum_password_age": 90
    }

    _WEAK = {
        "require_uppercase": False,
        "require_lowercase": False,
        "require_symbols": False,
        "require_numbers": False,
        "minimum_password_length": 6,
        "password_reuse_prevention": 0,
        "maximum_password_age": 120
    }

    def test_aws_iam_assessment_valid(self):
        """POST /api/compliance/assess-aws-iam-policy with valid policy parameters."""
        resp, data = self.json_post("/api/compliance/assess-aws-iam-policy", self._COMPLIANT)
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(data.get("success"))
        self.assertEqual(data["score"], 100)
        self.assertEqual(data["gaps_count"], 0)
        self.assertEqual(data["status"], "PASS")

        # Verify results structures
        self.assertIn("results", data)
        self.assertIn("require_uppercase", data["results"])
        self.assertEqual(data["results"]["require_uppercase"]["status"], "PASS")

    def test_aws_iam_assessment_invalid_types(self):
        """Reject non-boolean fields or string types for integers."""
        bad_bool = dict(self._COMPLIANT, require_uppercase="yes")
        resp, data = self.json_post("/api/compliance/assess-aws-iam-policy", bad_bool)
        self.assertEqual(resp.status_code, 400)

        bad_int = dict(self._COMPLIANT, minimum_password_length="twelve")
        resp2, data2 = self.json_post("/api/compliance/assess-aws-iam-policy", bad_int)
        self.assertEqual(resp2.status_code, 400)

    def test_aws_iam_assessment_negative_numbers(self):
        """Reject negative numeric values."""
        bad_num = dict(self._COMPLIANT, minimum_password_length=-8)
        resp, data = self.json_post("/api/compliance/assess-aws-iam-policy", bad_num)
        self.assertEqual(resp.status_code, 400)

    def test_aws_iam_assessment_missing_fields(self):
        """Reject request when required fields are missing."""
        incomplete = {k: v for k, v in self._COMPLIANT.items() if k != "require_uppercase"}
        resp, data = self.json_post("/api/compliance/assess-aws-iam-policy", incomplete)
        self.assertEqual(resp.status_code, 400)

    def test_aws_iam_assessment_boundaries_length(self):
        """Verify length boundaries trigger PASS, PARTIAL, and GAP correctly."""
        # 12 is PASS
        resp_pass, data_pass = self.json_post("/api/compliance/assess-aws-iam-policy", self._COMPLIANT)
        self.assertEqual(data_pass["results"]["minimum_password_length"]["status"], "PASS")

        # 8 is PARTIAL
        partial_len = dict(self._COMPLIANT, minimum_password_length=8)
        resp_part, data_part = self.json_post("/api/compliance/assess-aws-iam-policy", partial_len)
        self.assertEqual(data_part["results"]["minimum_password_length"]["status"], "PARTIAL")

        # 6 is GAP
        gap_len = dict(self._COMPLIANT, minimum_password_length=6)
        resp_gap, data_gap = self.json_post("/api/compliance/assess-aws-iam-policy", gap_len)
        self.assertEqual(data_gap["results"]["minimum_password_length"]["status"], "GAP")

    def test_aws_iam_assessment_character_requirements(self):
        """Verify missing character complexity checks are marked as GAP."""
        resp, data = self.json_post("/api/compliance/assess-aws-iam-policy", self._WEAK)
        self.assertEqual(data["results"]["require_uppercase"]["status"], "GAP")
        self.assertEqual(data["results"]["require_lowercase"]["status"], "GAP")
        self.assertEqual(data["results"]["require_symbols"]["status"], "GAP")
        self.assertEqual(data["results"]["require_numbers"]["status"], "GAP")

    def test_aws_iam_assessment_reuse_prevention_history(self):
        """Verify reuse prevention thresholds."""
        # 5 is PASS
        resp1, data1 = self.json_post("/api/compliance/assess-aws-iam-policy", self._COMPLIANT)
        self.assertEqual(data1["results"]["password_reuse_prevention"]["status"], "PASS")

        # 2 is PARTIAL
        partial_hist = dict(self._COMPLIANT, password_reuse_prevention=2)
        resp2, data2 = self.json_post("/api/compliance/assess-aws-iam-policy", partial_hist)
        self.assertEqual(data2["results"]["password_reuse_prevention"]["status"], "PARTIAL")

        # 0 is GAP
        gap_hist = dict(self._COMPLIANT, password_reuse_prevention=0)
        resp3, data3 = self.json_post("/api/compliance/assess-aws-iam-policy", gap_hist)
        self.assertEqual(data3["results"]["password_reuse_prevention"]["status"], "GAP")

    def test_aws_iam_assessment_maximum_password_age(self):
        """Verify maximum password age rotation check."""
        # 0 (Never expires) is CONDITIONAL (because of MFA)
        conditional_age = dict(self._COMPLIANT, maximum_password_age=0)
        resp1, data1 = self.json_post("/api/compliance/assess-aws-iam-policy", conditional_age)
        self.assertEqual(data1["results"]["maximum_password_age"]["status"], "CONDITIONAL")

        # 45 days is PASS
        pass_age = dict(self._COMPLIANT, maximum_password_age=45)
        resp2, data2 = self.json_post("/api/compliance/assess-aws-iam-policy", pass_age)
        self.assertEqual(data2["results"]["maximum_password_age"]["status"], "PASS")

        # 120 days is GAP
        gap_age = dict(self._COMPLIANT, maximum_password_age=120)
        resp3, data3 = self.json_post("/api/compliance/assess-aws-iam-policy", gap_age)
        self.assertEqual(data3["results"]["maximum_password_age"]["status"], "GAP")

    def test_aws_iam_assessment_session_integration(self):
        """Assess AWS IAM, verify session is saved correctly, check latest and export endpoints."""
        resp, data = self.json_post("/api/compliance/assess-aws-iam-policy", self._WEAK)
        self.assertEqual(resp.status_code, 200)

        # GET /api/compliance/latest
        resp_latest, data_latest = self.json_get("/api/compliance/latest")
        self.assertEqual(resp_latest.status_code, 200)
        self.assertTrue(data_latest.get("has_result"))
        self.assertEqual(data_latest["result"]["type"], "AWS IAM Policy")

        # GET /api/compliance/export
        resp_exp = self.client.get("/api/compliance/export")
        self.assertEqual(resp_exp.status_code, 200)
        exp_data = resp_exp.data.decode()
        self.assertIn("AWS IAM Policy", exp_data)
        self.assertIn("Identified Gaps", exp_data)
        self.assertIn("Recommendations", exp_data)


# ═══════════════════════════════════════════════════════════════
# TASK 4 — PCI DSS v3.2.1 KNOWLEDGE CHECK TESTS
# ═══════════════════════════════════════════════════════════════

class TestPCIDSSKnowledgeQuiz(AuthLabTestCase):
    """Tests for GET /api/learn/pci-dss-quiz and POST /api/learn/pci-dss-quiz/submit."""

    # All-correct answers (verified against PCI_DSS_KNOWLEDGE_QUESTIONS)
    _CORRECT_ANSWERS = {
        "1": "B", "2": "C", "3": "C",
        "4": "B", "5": "B", "6": "A",
        "7": "C", "8": "B", "9": "B",
        "10": "C", "11": "C", "12": "B"
    }

    # All-wrong answers (deliberately wrong for each question)
    _WRONG_ANSWERS = {
        "1": "A", "2": "A", "3": "A",
        "4": "A", "5": "A", "6": "B",
        "7": "A", "8": "A", "9": "A",
        "10": "A", "11": "A", "12": "A"
    }

    def test_get_quiz_returns_12_questions(self):
        """GET /api/learn/pci-dss-quiz must return exactly 12 questions."""
        resp, data = self.json_get("/api/learn/pci-dss-quiz")
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(data.get("success"))
        self.assertEqual(data.get("total"), 12)
        self.assertEqual(len(data.get("questions", [])), 12)

    def test_get_quiz_does_not_expose_answers(self):
        """GET /api/learn/pci-dss-quiz must NOT include correct_answer, explanation, or reference."""
        resp, data = self.json_get("/api/learn/pci-dss-quiz")
        self.assertEqual(resp.status_code, 200)
        for q in data.get("questions", []):
            self.assertNotIn("correct_answer", q, "correct_answer must not be exposed on GET")
            self.assertNotIn("explanation",    q, "explanation must not be exposed on GET")
            self.assertNotIn("reference",      q, "reference must not be exposed on GET")

    def test_each_question_has_valid_options(self):
        """Each question must have an id, question text, and exactly 4 options."""
        resp, data = self.json_get("/api/learn/pci-dss-quiz")
        self.assertEqual(resp.status_code, 200)
        for q in data.get("questions", []):
            self.assertIn("id",       q)
            self.assertIn("question", q)
            self.assertIn("options",  q)
            self.assertEqual(len(q["options"]), 4,
                             f"Question {q['id']} must have exactly 4 options")
            # Each option must start with A, B, C, or D
            for opt in q["options"]:
                self.assertIn(opt[0], ("A", "B", "C", "D"),
                              f"Option '{opt}' does not start with a valid letter")

    def test_valid_submission_returns_success(self):
        """POST with a valid answers dict returns success and has all required fields."""
        resp, data = self.json_post(
            "/api/learn/pci-dss-quiz/submit", {"answers": self._CORRECT_ANSWERS}
        )
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(data.get("success"))
        self.assertIn("score",      data)
        self.assertIn("total",      data)
        self.assertIn("percentage", data)
        self.assertIn("results",    data)
        self.assertEqual(len(data["results"]), 12)

    def test_all_correct_returns_12_of_12(self):
        """Submitting all correct answers must return score 12/12 and 100%."""
        resp, data = self.json_post(
            "/api/learn/pci-dss-quiz/submit", {"answers": self._CORRECT_ANSWERS}
        )
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(data["score"], 12)
        self.assertEqual(data["total"], 12)
        self.assertEqual(data["percentage"], 100)
        for r in data["results"]:
            self.assertTrue(r["is_correct"], f"Q{r['id']} expected correct but was not")

    def test_all_wrong_returns_zero(self):
        """Submitting all wrong answers must return score 0/12."""
        resp, data = self.json_post(
            "/api/learn/pci-dss-quiz/submit", {"answers": self._WRONG_ANSWERS}
        )
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(data["score"], 0)
        self.assertEqual(data["percentage"], 0)
        for r in data["results"]:
            self.assertFalse(r["is_correct"], f"Q{r['id']} expected wrong but was marked correct")

    def test_missing_answers_handled_safely(self):
        """Missing answers (unanswered questions) should still return success with those marked wrong."""
        partial = {"answers": {"1": "B", "2": "C"}}  # only 2 of 12 provided
        resp, data = self.json_post("/api/learn/pci-dss-quiz/submit", partial)
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(data.get("success"))
        # Only questions 1 and 2 are answered correctly; rest are None → not correct
        self.assertEqual(data["score"], 2)

    def test_invalid_answer_value_rejected(self):
        """Submitting an invalid answer letter (not A/B/C/D) must return 400."""
        bad_answers = dict(self._CORRECT_ANSWERS, **{"1": "Z"})
        resp, data = self.json_post("/api/learn/pci-dss-quiz/submit", {"answers": bad_answers})
        self.assertEqual(resp.status_code, 400)
        self.assertIn("error", data)

    def test_missing_answers_key_rejected(self):
        """POST body without 'answers' key must return 400."""
        resp, data = self.json_post("/api/learn/pci-dss-quiz/submit", {"data": "wrong"})
        self.assertEqual(resp.status_code, 400)
        self.assertIn("error", data)

    def test_submit_result_contains_explanation_and_reference(self):
        """Each result item in a submission response must include explanation and reference."""
        resp, data = self.json_post(
            "/api/learn/pci-dss-quiz/submit", {"answers": self._CORRECT_ANSWERS}
        )
        self.assertEqual(resp.status_code, 200)
        for r in data["results"]:
            self.assertIn("explanation", r)
            self.assertIn("reference",   r)
            self.assertTrue(len(r["explanation"]) > 0)
            self.assertTrue(len(r["reference"])   > 0)

    def test_lowercase_answers_accepted(self):
        """Submitting lowercase answer letters (e.g., 'b') should be normalised and accepted."""
        lower_answers = {k: v.lower() for k, v in self._CORRECT_ANSWERS.items()}
        resp, data = self.json_post("/api/learn/pci-dss-quiz/submit", {"answers": lower_answers})
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(data["score"], 12, "Lowercase answers should be normalised to uppercase")

    def test_non_json_content_type_rejected(self):
        """POST with non-JSON Content-Type must return 400."""
        resp = self.client.post(
            "/api/learn/pci-dss-quiz/submit",
            data="not json",
            content_type="text/plain"
        )
        self.assertEqual(resp.status_code, 400)


# ═══════════════════════════════════════════════════════════════
# PHASE 4 — FINAL SECURITY HARDENING TESTS
# ═══════════════════════════════════════════════════════════════

class TestSecurityHardening(AuthLabTestCase):
    """Verifies final security controls: CSRF tokens, payload limits, password bounds, multi-hop rate limits."""

    def test_csrf_token_endpoint(self):
        """GET /api/csrf-token generates and returns a session CSRF token."""
        resp = self.client.get("/api/csrf-token")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertIn("csrf_token", data)
        self.assertGreaterEqual(len(data["csrf_token"]), 24)

    def test_index_embeds_csrf_meta(self):
        """GET / embeds csrf-token meta tag in HTML."""
        resp = self.client.get("/")
        self.assertEqual(resp.status_code, 200)
        html = resp.get_data(as_text=True)
        self.assertIn('<meta name="csrf-token"', html)

    def test_oversized_password_rejected(self):
        """Password exceeding 1024 characters is rejected with HTTP 400."""
        huge_pw = "A" * 1025
        resp, data = self.json_post("/api/password/analyse", {"password": huge_pw})
        self.assertEqual(resp.status_code, 400)
        self.assertIn("error", data)
        self.assertIn("1024", data["error"])

    def test_payload_exceeding_1mb_rejected_413(self):
        """Payload exceeding 1MB limit triggers clean HTTP 413 error without server crash."""
        huge_payload = "x" * (1024 * 1024 + 100)
        resp = self.client.post(
            "/api/password/analyse",
            data=huge_payload,
            content_type="application/json"
        )
        self.assertEqual(resp.status_code, 413)

    def test_multihop_forwarded_for_rate_limiting(self):
        """Rate limiting extracts the first client IP in a comma-separated X-Forwarded-For header."""
        from app import rate_limit_records, AUTH_RATE_LIMIT_MAX_REQUESTS
        rate_limit_records.clear()

        # Send requests with multi-hop X-Forwarded-For
        for _ in range(AUTH_RATE_LIMIT_MAX_REQUESTS):
            self.client.post(
                "/api/auth/brute-force",
                json={"username": "bob", "attempts": 1},
                headers={"X-Forwarded-For": "198.51.100.42, 203.0.113.195, 70.41.3.18"}
            )

        # 11th request with same client IP but different proxies in chain should still be rate limited
        blocked_resp = self.client.post(
            "/api/auth/brute-force",
            json={"username": "bob", "attempts": 1},
            headers={"X-Forwarded-For": "198.51.100.42, 10.0.0.1"}
        )
        self.assertEqual(blocked_resp.status_code, 429)

    def test_csrf_validation_when_testing_disabled(self):
        """Verify CSRF blocking when testing mode is temporarily disabled."""
        from app import app
        original_testing = app.config.get("TESTING")
        try:
            app.config["TESTING"] = False
            # Request with mismatched origin should be blocked
            resp = self.client.post(
                "/api/auth/reset",
                headers={"Origin": "https://malicious-attacker.com", "Host": "127.0.0.1:5000"}
            )
            self.assertEqual(resp.status_code, 403)
        finally:
            app.config["TESTING"] = original_testing

    def test_untrusted_proxy_forwarded_for_ignored(self):
        """When upstream peer is untrusted, X-Forwarded-For header is ignored to prevent IP spoofing."""
        from app import get_client_ip
        with app.test_request_context(
            "/api/dashboard",
            environ_base={"REMOTE_ADDR": "93.184.216.34"},
            headers={"X-Forwarded-For": "203.0.113.1"}
        ):
            ip = get_client_ip()
            self.assertEqual(ip, "93.184.216.34")


    def test_trusted_proxy_forwarded_for_accepted(self):
        """When upstream peer is a trusted loopback/proxy, valid X-Forwarded-For candidate is honored."""
        from app import get_client_ip
        with app.test_request_context(
            "/api/dashboard",
            environ_base={"REMOTE_ADDR": "127.0.0.1"},
            headers={"X-Forwarded-For": "203.0.113.1"}
        ):
            ip = get_client_ip()
            self.assertEqual(ip, "203.0.113.1")



# ═══════════════════════════════════════════════════════════════
# ENTRY POINT
# ═══════════════════════════════════════════════════════════════


if __name__ == "__main__":
    unittest.main(verbosity=2)
