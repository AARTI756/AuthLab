"""
Smart Authentication Testing Tool
==================================
A Flask-based academic project for analyzing and testing authentication mechanisms.
Modules: Password Security, Auth Testing, MFA, Educational UI, Security Dashboard
"""

from flask import Flask, render_template, request, jsonify, session
from werkzeug.exceptions import HTTPException
import random
import string
import time
import re
import json
import os
import secrets
import hashlib
import smtplib
from email.mime.text import MIMEText
from datetime import datetime
from functools import wraps
import ipaddress
from werkzeug.security import generate_password_hash, check_password_hash
from security_events import record_security_event, query_security_events

app = Flask(__name__)

# Load environment variables from .env
def load_env_file():
    """Load configuration from a local .env file into environment variables."""
    env_path = os.path.join(os.path.dirname(__file__), ".env")
    if os.path.exists(env_path):
        with open(env_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                if "=" in line:
                    key, val = line.split("=", 1)
                    val = val.strip().strip("'\"")
                    os.environ[key.strip()] = val

load_env_file()

# Configure Flask session key securely
secret_key = os.environ.get("SECRET_KEY")
if not secret_key:
    print("\n[WARNING] SECRET_KEY not found in environment. Generating a temporary random key for this session.")
    secret_key = secrets.token_hex(24)
app.secret_key = secret_key

# ─────────────────────────────────────────────
# ENVIRONMENT DETECTION
# ─────────────────────────────────────────────
# Set FLASK_ENV=production in the environment (or .env) for production deployments.
# Development (default): HTTP localhost, debug enabled, cookies work without HTTPS.
# Production: HTTPS required, secure cookies, HSTS, debug disabled.
IS_PRODUCTION = os.environ.get("FLASK_ENV", "development").strip().lower() == "production"

# Flask session cookie security configuration
# HTTPONLY: JavaScript cannot read the session cookie (prevents XSS session theft)
app.config["SESSION_COOKIE_HTTPONLY"] = True
# SAMESITE: Prevents cross-site request forgery via cookie on cross-origin requests
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
# SECURE: Only transmit cookie over HTTPS.
#   - Development: False — works on HTTP localhost without breaking MFA sessions.
#   - Production:  True  — requires HTTPS; set FLASK_ENV=production in your server environment.
app.config["SESSION_COOKIE_SECURE"] = IS_PRODUCTION

# Maximum request payload size (1 MB limit mitigates memory exhaustion DoS)
app.config["MAX_CONTENT_LENGTH"] = 1 * 1024 * 1024

# ─────────────────────────────────────────────
# CONFIG & CONSTANTS
# ─────────────────────────────────────────────

MAX_LOGIN_ATTEMPTS = 3          # Account locks after this many failures
OTP_EXPIRY_SECONDS = 120        # OTP valid for 2 minutes
OTP_LENGTH         = 6          # Digits in generated OTP
MAX_OTP_ATTEMPTS   = 3          # Maximum attempts to enter OTP before invalidation

# Configurable Rate Limit parameters for security hardening
AUTH_RATE_LIMIT_WINDOW = 60         # 60-second sliding window
AUTH_RATE_LIMIT_MAX_REQUESTS = 10   # Max 10 authentication requests per window per IP
rate_limit_records = {}             # Tracks request timestamps: {(ip, endpoint): [timestamps]}

# Trusted reverse-proxy configuration
# Set TRUST_PROXY=true to honor X-Forwarded-For from authorized upstream proxies.
# TRUSTED_PROXIES can specify explicit IPs or CIDR networks (comma-separated).
# Defaults trust loopback and private/container networks (standard for Render / Docker).
TRUST_PROXY = os.environ.get("TRUST_PROXY", "true" if IS_PRODUCTION else "true").lower() in ("true", "1", "yes")
TRUSTED_PROXIES = [p.strip() for p in os.environ.get("TRUSTED_PROXIES", "127.0.0.1,::1,localhost,testclient").split(",") if p.strip()]

def is_trusted_proxy(remote_addr: str) -> bool:
    """
    Determine if the immediate connection peer (request.remote_addr) is an authorized reverse proxy.
    Only trusted proxies are permitted to supply client IP addresses via X-Forwarded-For.
    """
    if not TRUST_PROXY:
        return False
    if not remote_addr:
        # In-process Flask test_client may have None or empty remote_addr
        return True
    if "*" in TRUSTED_PROXIES or remote_addr in TRUSTED_PROXIES:
        return True
    try:
        ip = ipaddress.ip_address(remote_addr)
        if ip.is_loopback or ip.is_private:
            return True
        for trusted in TRUSTED_PROXIES:
            try:
                if "/" in trusted and ip in ipaddress.ip_network(trusted, strict=False):
                    return True
            except ValueError:
                pass
    except ValueError:
        pass
    return False

def get_client_ip() -> str:
    """
    Extract and sanitize client IP address handling multi-hop proxies safely.
    Validates that:
      1. Forwarded headers are only evaluated when the immediate peer is a trusted reverse proxy.
      2. The extracted client candidate is a syntactically valid IPv4 or IPv6 address.
    Falls back strictly to request.remote_addr or '127.0.0.1' when untrusted, missing, or malformed.
    """
    peer = request.remote_addr or ""
    if is_trusted_proxy(peer):
        xff = request.headers.get("X-Forwarded-For")
        if xff:
            candidate = xff.split(",")[0].strip()
            if candidate:
                try:
                    ip_obj = ipaddress.ip_address(candidate)
                    return str(ip_obj)
                except ValueError:
                    pass
    return peer or "127.0.0.1"


def rate_limit(endpoint_name):
    """Decorator to apply sliding-window rate limiting to API endpoints by client IP."""
    def decorator(f):
        @wraps(f)
        def wrapped(*args, **kwargs):
            ip = get_client_ip()
            key = (ip, endpoint_name)
            now = time.time()
            
            # Filter timestamps to keep only those within the current window
            timestamps = rate_limit_records.get(key, [])
            timestamps = [t for t in timestamps if now - t < AUTH_RATE_LIMIT_WINDOW]
            
            if len(timestamps) >= AUTH_RATE_LIMIT_MAX_REQUESTS:
                log_event("RATE_LIMIT_TRIGGERED", f"Rate limit exceeded for IP {ip} on '{endpoint_name}'", "medium", outcome="BLOCKED", module="AUTH")
                return jsonify({
                    "success": False,
                    "message": "Too many requests. Please wait before trying again."
                }), 429
            
            timestamps.append(now)
            rate_limit_records[key] = timestamps
            return f(*args, **kwargs)
        return wrapped
    return decorator

# Common passwords list (inline for portability; also loaded from file)
COMMON_PASSWORDS_INLINE = [
    "password","123456","password123","admin","letmein","welcome",
    "monkey","dragon","master","iloveyou","sunshine","princess","football",
    "qwerty","abc123","111111","1234567","password1","12345678","123456789",
    "superman","batman","michael","shadow","123123","654321","pass","test",
    "guest","login","hello","root","toor","admin123","user","pass123",
]

# In-memory "database" of demo accounts (username → hashed-style password)
DEMO_ACCOUNTS = {
    "alice":   {"password_hash": "scrypt:32768:8:1$QyD0cztP47TqCwjT$2bae8f8e262ed98276082a685e3dd1a3b6efd0c5b7351ec4c49d4138501177b7b6e4f23022d3c1dac1ff35f5fbb5cb7411ff09a84c9fe4cc22cd8dfb93dc9f32", "locked": False, "attempts": 0, "is_in_bf_space": False},
    "bob":     {"password_hash": "scrypt:32768:8:1$NDQIg8InpHsHg9z3$124632831af6c8a3082e91ec38d19b959a7a8c23a5e26d4281d5e9b11325a7822ceff251764bed72e2197c6f974fa8fe97b2fd7141b446f45699f04e27ba600d", "locked": False, "attempts": 0, "is_in_bf_space": True},
    "charlie": {"password_hash": "scrypt:32768:8:1$uysfVR3OCD2zk6Lw$53af27e17d9dcb6780558d9e6a7b8cf712bbe56624c2cf8978a1023d33342868d2e8b1aedfe4f73db75c53296d09e73b9e7a3d7e6112496bb8b1b04ba3a6983c", "locked": False, "attempts": 0, "is_in_bf_space": True},
    "dave":    {"password_hash": "scrypt:32768:8:1$dOEEXQaXSB00aoGK$36e44718d779ed434edfb30ad3f8d6adf825558a456d06fb64b3b04df03decbaf76e74b474d6622b3314c417afc0d2b1d1610f5a10baa7192d7a3c202322154c", "locked": False, "attempts": 0, "is_in_bf_space": False},
}

# Security event log (in-memory for this session)
security_log = []


# ─────────────────────────────────────────────
# HELPER: load common passwords from file
# ─────────────────────────────────────────────
def load_common_passwords():
    """Load common passwords from wordlist.txt; fall back to inline list."""
    path = os.path.join(os.path.dirname(__file__), "wordlist.txt")
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            words = [line.strip().lower() for line in f if line.strip()]
        return list(set(words + COMMON_PASSWORDS_INLINE))
    return COMMON_PASSWORDS_INLINE

COMMON_PASSWORDS = load_common_passwords()


# ─────────────────────────────────────────────
# HELPER: log security events
# ─────────────────────────────────────────────
def log_event(event_type, detail, risk="low", outcome=None, module=None):
    """
    Append an event to both the in-memory security log and SQLite audit trail.
    Preserves full backward compatibility with legacy calls and tests.
    """
    ev_upper = str(event_type).upper()
    if module is None:
        if ev_upper.startswith("MFA_") or "OTP" in ev_upper:
            module = "MFA"
        elif "BRUTE_FORCE" in ev_upper or "DICT_ATTACK" in ev_upper or "ACCOUNT_LOCKED" in ev_upper or "ACCOUNTS_RESET" in ev_upper:
            module = "AUTH"
        elif "PASSWORD_" in ev_upper:
            module = "PASSWORD"
        elif "SECURITY_ASSESSMENT" in ev_upper:
            module = "ASSESSMENT"
        elif "POLICY" in ev_upper or "COMPLIANCE" in ev_upper or "QUIZ" in ev_upper:
            module = "COMPLIANCE"
        else:
            module = "CORE"

    if outcome is None:
        if "FAIL" in ev_upper or "LOCKED" in ev_upper or "ERROR" in ev_upper:
            outcome = "FAILURE"
        elif "LIMIT_EXCEEDED" in ev_upper:
            outcome = "BLOCKED"
        elif "TRIGGERED" in ev_upper:
            outcome = "TRIGGERED"
        elif "EXPIRED" in ev_upper:
            outcome = "EXPIRED"
        else:
            outcome = "SUCCESS"

    return record_security_event(
        event_type=event_type,
        detail=detail,
        severity=risk,
        outcome=outcome,
        module=module,
        in_memory_log=security_log
    )


# ═══════════════════════════════════════════════════════════════
# MODULE 1 — PASSWORD SECURITY
# ═══════════════════════════════════════════════════════════════

def analyse_password(password: str) -> dict:
    """
    Analyse a password and return strength details.
    Ensures Unicode input is handled correctly and empty strings are validated.
    """
    if not password:
        return {
            "strength":    "Weak",
            "score":       0,
            "checks":      {
                "length_ok":       False,
                "has_uppercase":   False,
                "has_lowercase":   False,
                "has_digit":       False,
                "has_special":     False,
                "not_common":      False,
                "long_enough":     False,
                "very_long":       False,
            },
            "suggestions": ["Password cannot be empty. Please enter a password."],
            "length":      0,
        }

    checks = {
        "length_ok":       len(password) >= 8,
        "has_uppercase":   bool(re.search(r"[A-Z]", password)),
        "has_lowercase":   bool(re.search(r"[a-z]", password)),
        "has_digit":       bool(re.search(r"\d",    password)),
        "has_special":     bool(re.search(r"[!@#$%^&*()_+\-=\[\]{};':\"\\|,.<>\/?]", password)),
        "not_common":      password.lower() not in COMMON_PASSWORDS,
        "long_enough":     len(password) >= 12,
        "very_long":       len(password) >= 16,
    }

    # Weighted scoring
    score = 0
    if checks["length_ok"]:    score += 15
    if checks["has_uppercase"]: score += 15
    if checks["has_lowercase"]: score += 15
    if checks["has_digit"]:     score += 15
    if checks["has_special"]:   score += 20
    if checks["not_common"]:    score += 10
    if checks["long_enough"]:   score += 5
    if checks["very_long"]:     score += 5

    # Determine strength label
    if score < 40 or not checks["not_common"]:
        strength = "Weak"
    elif score < 70:
        strength = "Medium"
    else:
        strength = "Strong"

    # Build suggestions
    suggestions = []
    if not checks["length_ok"]:    suggestions.append("Use at least 8 characters.")
    if not checks["has_uppercase"]: suggestions.append("Add uppercase letters (A-Z).")
    if not checks["has_lowercase"]: suggestions.append("Add lowercase letters (a-z).")
    if not checks["has_digit"]:     suggestions.append("Include numbers (0-9).")
    if not checks["has_special"]:   suggestions.append("Add special characters (!@#$%^&*).")
    if not checks["not_common"]:    suggestions.append("This is a commonly used password — choose something unique.")
    if not checks["long_enough"]:   suggestions.append("Aim for 12+ characters for better security.")

    if not suggestions:
        suggestions.append("Excellent! Your password meets all security criteria.")

    return {
        "strength":    strength,
        "score":       score,
        "checks":      checks,
        "suggestions": suggestions,
        "length":      len(password),
    }


# ═══════════════════════════════════════════════════════════════
# MODULE 2 — AUTHENTICATION TESTING
# ═══════════════════════════════════════════════════════════════

def simulate_brute_force(target_username: str, max_attempts: int = 10) -> dict:
    """
    Simulate a brute-force attack on a demo account.
    Generates deterministic passwords and checks them against the stored hash.
    Enforces and updates the actual database account lockout state.
    """
    account = DEMO_ACCOUNTS.get(target_username)
    if not account:
        return {"error": "User not found"}

    if account.get("locked"):
        return {
            "username":     target_username,
            "attempts":     [],
            "total":        0,
            "success":      False,
            "locked":       True,
            "vulnerable":   False,
            "verdict":      "LOCKED OUT",
            "reason":       "Account is currently locked. Reset accounts to retry.",
        }

    attempts = []
    success  = False
    locked   = False

    # Use deterministic RNG based on username for reproducible results
    rng = random.Random(target_username)

    for i in range(max_attempts):
        if account.get("locked"):
            attempts.append({
                "attempt":   i + 1,
                "tried":     "[BLOCKED]",
                "result":    "✗ Locked Out",
                "matched":   False,
            })
            locked = True
            continue

        # Generate a random candidate password (4–8 chars)
        length    = rng.randint(4, 8)
        candidate = "".join(rng.choices(string.ascii_lowercase + string.digits, k=length))
        
        # Update real database attempts
        account["attempts"] = account.get("attempts", 0) + 1
        matched = check_password_hash(account["password_hash"], candidate)

        attempts.append({
            "attempt":   i + 1,
            "tried":     candidate,
            "result":    "✓ Match!" if matched else "✗ Failed",
            "matched":   matched,
        })

        if matched:
            success = True
            account["attempts"] = 0
            log_event("BRUTE_FORCE_SUCCESS", f"Password found for '{target_username}' after {i+1} attempts", "high")
            break

        # Lock after MAX_LOGIN_ATTEMPTS failures
        if account["attempts"] >= MAX_LOGIN_ATTEMPTS:
            account["locked"] = True
            locked = True
            log_event("ACCOUNT_LOCKED", f"'{target_username}' locked after {MAX_LOGIN_ATTEMPTS} failed attempts", "high")

    # Determine vulnerability based on metadata
    is_vulnerable = account.get("is_in_bf_space", False)

    log_event("BRUTE_FORCE_SIM", f"Brute-force simulation on '{target_username}': {'SUCCESS' if success else 'FAILED'}", "high" if success else "medium")

    if success:
        verdict = "VULNERABLE"
        reason = "Password cracked during simulation."
    elif not is_vulnerable:
        verdict = "SECURE (SIMULATOR)"
        reason = "Target password is outside the selected simulation search space."
    else:
        verdict = "SECURE (SESSION)"
        reason = "Password is in search space but was not found within attempt limits."

    return {
        "username":     target_username,
        "attempts":     attempts,
        "total":        len(attempts),
        "success":      success,
        "locked":       locked,
        "vulnerable":   is_vulnerable,
        "verdict":      verdict,
        "reason":       reason,
    }


def simulate_dictionary_attack(target_username: str) -> dict:
    """
    Simulate a dictionary attack using the common-passwords wordlist.
    Checks each word against the account's password hash.
    Enforces account lockouts correctly.
    """
    account = DEMO_ACCOUNTS.get(target_username)
    if not account:
        return {"error": "User not found"}

    if account.get("locked"):
        return {
            "username":  target_username,
            "attempts":  [],
            "found":     False,
            "found_at":  None,
            "locked":    True,
            "verdict":   "LOCKED OUT — Account is currently locked.",
            "wordlist_size": len(COMMON_PASSWORDS),
        }

    attempts        = []
    found           = False
    found_at        = None
    locked          = False

    # Display limit for UI logs performance
    display_limit = 30

    for idx, word in enumerate(COMMON_PASSWORDS):
        if account.get("locked"):
            if idx < display_limit:
                attempts.append({
                    "attempt": idx + 1,
                    "tried":   "[BLOCKED]",
                    "result":  "✗ Locked Out",
                    "matched": False,
                })
            locked = True
            continue

        account["attempts"] = account.get("attempts", 0) + 1
        matched = check_password_hash(account["password_hash"], word)

        if idx < display_limit or matched:
            attempts.append({
                "attempt": idx + 1,
                "tried":   word,
                "result":  "✓ Match!" if matched else "✗ Failed",
                "matched": matched,
            })

        if matched:
            found    = True
            found_at = idx + 1
            account["attempts"] = 0
            log_event("DICT_ATTACK_SUCCESS", f"Password found in dictionary for '{target_username}'", "high")
            break

        if account["attempts"] >= MAX_LOGIN_ATTEMPTS:
            account["locked"] = True
            locked = True
            log_event("ACCOUNT_LOCKED", f"'{target_username}' locked after {MAX_LOGIN_ATTEMPTS} failed attempts", "high")

    log_event("DICT_ATTACK", f"Dictionary attack on '{target_username}': {'FOUND' if found else 'NOT FOUND'}", "high" if found else "low")

    if found:
        verdict = "VULNERABLE — password found in dictionary"
    elif locked:
        verdict = "SECURE (LOCKOUT) — attack blocked by account lockout policy"
    else:
        verdict = "SECURE — password not in common wordlist"

    return {
        "username":  target_username,
        "attempts":  attempts,
        "found":     found,
        "found_at":  found_at,
        "locked":    locked,
        "verdict":   verdict,
        "wordlist_size": len(COMMON_PASSWORDS),
    }


# ═══════════════════════════════════════════════════════════════
# MODULE 3 — MULTI-FACTOR AUTHENTICATION (MFA)
# ═══════════════════════════════════════════════════════════════

# ═══════════════════════════════════════════════════════════════
# MODULE 3 — MULTI-FACTOR AUTHENTICATION (MFA)
# ═══════════════════════════════════════════════════════════════

def generate_otp() -> str:
    """Generate a cryptographically secure numeric OTP of OTP_LENGTH digits."""
    return "".join(secrets.choice(string.digits) for _ in range(OTP_LENGTH))


def send_otp_email(recipient_email: str, otp: str) -> bool:
    """Send OTP email using standard library smtplib with environment variable settings."""
    smtp_host = os.environ.get("SMTP_HOST")
    smtp_port = os.environ.get("SMTP_PORT")
    smtp_username = os.environ.get("SMTP_USERNAME")
    smtp_password = os.environ.get("SMTP_PASSWORD")
    smtp_from = os.environ.get("SMTP_FROM")

    if not smtp_host or not smtp_from:
        return False

    try:
        port = int(smtp_port) if smtp_port else 587
        
        # Build standard text email
        body = (
            f"Dear User,\n\n"
            f"Your AUTHLAB Multi-Factor Authentication (MFA) One-Time Verification Code is: {otp}\n\n"
            f"This code will expire in 2 minutes (120 seconds).\n"
            f"It is only valid for the current authentication attempt.\n\n"
            f"WARNING: This is an academic demonstration message. Do not share this code with anyone.\n\n"
            f"Regards,\n"
            f"AUTHLAB Security Assessment Tool"
        )
        msg = MIMEText(body)
        msg["Subject"] = "[AUTHLAB] MFA Security Verification Code"
        msg["From"] = smtp_from
        msg["To"] = recipient_email

        # Connect and authenticate
        if port == 465:
            server = smtplib.SMTP_SSL(smtp_host, port, timeout=10)
        else:
            server = smtplib.SMTP(smtp_host, port, timeout=10)
            if port == 587:
                server.starttls()

        if smtp_username and smtp_password:
            server.login(smtp_username, smtp_password)

        server.sendmail(smtp_from, [recipient_email], msg.as_string())
        server.quit()
        return True
    except Exception as e:
        log_event("SMTP_ERROR", f"Failed to send email to {recipient_email}: {str(e)}", "medium")
        return False


def verify_password_for_mfa(username: str, password: str) -> dict:
    """
    Step 1 of MFA: verify the password.
    If correct, generate + store OTP hash and send secure email.
    """
    account = DEMO_ACCOUNTS.get(username)

    if not account:
        return {"success": False, "message": "User not found."}

    if account.get("locked"):
        return {"success": False, "message": "Account is locked due to too many failed attempts."}

    if not check_password_hash(account["password_hash"], password):
        # Increment failed attempts on the demo account
        account["attempts"] = account.get("attempts", 0) + 1
        if account["attempts"] >= MAX_LOGIN_ATTEMPTS:
            account["locked"] = True
            log_event("ACCOUNT_LOCKED", f"'{username}' locked after {MAX_LOGIN_ATTEMPTS} failed attempts", "high")
            return {"success": False, "message": f"Account locked after {MAX_LOGIN_ATTEMPTS} failed attempts."}
        log_event("MFA_PW_FAIL", f"Wrong password for '{username}'", "medium")
        return {"success": False, "message": "Incorrect password."}

    # Verify SMTP configuration
    smtp_host = os.environ.get("SMTP_HOST")
    smtp_from = os.environ.get("SMTP_FROM")
    recipient_email = os.environ.get("MFA_OTP_RECIPIENT")

    if not smtp_host or not smtp_from or not recipient_email:
        log_event("MFA_PW_SUCCESS", f"Password verified for '{username}', but SMTP is not configured.", "medium")
        return {"success": False, "message": "Email delivery is not configured. Please configure SMTP in .env to receive OTP."}

    # Password correct — invalidate previous OTP session state to prevent reuse
    session.pop("mfa_otp_hash", None)
    session.pop("mfa_user", None)
    session.pop("mfa_expires", None)
    session.pop("mfa_otp_attempts", None)
    session.pop("mfa_verified", None)

    # Generate cryptographically secure OTP
    otp = generate_otp()
    otp_hash = hashlib.sha256(otp.encode()).hexdigest()

    # Send the email
    email_sent = send_otp_email(recipient_email, otp)
    if not email_sent:
        log_event("MFA_PW_SUCCESS", f"Password verified for '{username}', but sending OTP email failed.", "medium")
        return {"success": False, "message": "Failed to send OTP email. Please check server SMTP configuration or logs."}

    # Store OTP hash and details in session
    session["mfa_otp_hash"]     = otp_hash
    session["mfa_user"]         = username
    session["mfa_expires"]      = time.time() + OTP_EXPIRY_SECONDS
    session["mfa_otp_attempts"] = 0
    session["mfa_verified"]     = False

    # Reset failed counter
    account["attempts"] = 0

    log_event("MFA_PW_SUCCESS", f"Password verified for '{username}'", "low")
    log_event("MFA_OTP_SENT", f"OTP sent to configured recipient for '{username}'", "low")

    return {
        "success":  True,
        "message":  "Password verified! A verification code has been sent to your configured email address.",
        "username": username,
        "expires_in": OTP_EXPIRY_SECONDS
    }


def verify_otp(entered_otp: str) -> dict:
    """
    Step 2 of MFA: verify the OTP hash stored in the session.
    """
    stored_otp_hash = session.get("mfa_otp_hash")
    expires         = session.get("mfa_expires", 0)
    username        = session.get("mfa_user", "unknown")
    attempts        = session.get("mfa_otp_attempts", 0)

    if not stored_otp_hash:
        return {"success": False, "message": "No active OTP session. Please start over."}

    if time.time() > expires:
        session.pop("mfa_otp_hash", None)
        session.pop("mfa_expires", None)
        session.pop("mfa_otp_attempts", None)
        log_event("MFA_OTP_EXPIRED", f"OTP expired for '{username}'", "medium")
        return {"success": False, "message": "OTP has expired. Please request a new one."}

    if attempts >= MAX_OTP_ATTEMPTS:
        session.pop("mfa_otp_hash", None)
        session.pop("mfa_expires", None)
        session.pop("mfa_otp_attempts", None)
        log_event("MFA_OTP_LIMIT_EXCEEDED", f"OTP verification attempts limit exceeded for '{username}'", "high")
        return {"success": False, "message": "Maximum OTP verification attempts exceeded. Session invalidated."}

    entered_hash = hashlib.sha256(entered_otp.strip().encode()).hexdigest()

    if entered_hash != stored_otp_hash:
        attempts += 1
        session["mfa_otp_attempts"] = attempts
        log_event("MFA_OTP_FAIL", f"Incorrect OTP entered for '{username}'", "medium")
        
        if attempts >= MAX_OTP_ATTEMPTS:
            session.pop("mfa_otp_hash", None)
            session.pop("mfa_expires", None)
            session.pop("mfa_otp_attempts", None)
            log_event("MFA_OTP_LIMIT_EXCEEDED", f"OTP verification attempts limit exceeded for '{username}'", "high")
            return {"success": False, "message": "Incorrect OTP. Maximum attempts exceeded. Session invalidated."}
            
        return {"success": False, "message": f"Incorrect OTP. {MAX_OTP_ATTEMPTS - attempts} attempt(s) remaining."}

    # OTP correct
    session["mfa_verified"] = True
    session.pop("mfa_otp_hash", None)
    session.pop("mfa_expires", None)
    session.pop("mfa_otp_attempts", None)
    log_event("MFA_OTP_SUCCESS", f"MFA completed successfully for '{username}'", "low")

    return {
        "success":  True,
        "message":  f"MFA successful! Welcome, {username}.",
        "username": username,
    }


# ═══════════════════════════════════════════════════════════════
# MODULE 5 — SECURITY DASHBOARD
# ═══════════════════════════════════════════════════════════════

def get_dashboard_data() -> dict:
    """Aggregate security events into a dashboard summary."""
    high_events   = [e for e in security_log if e["risk"] == "high"]
    medium_events = [e for e in security_log if e["risk"] == "medium"]

    if len(high_events) >= 3:
        risk_level = "High"
    elif len(high_events) >= 1 or len(medium_events) >= 3:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    vulnerabilities = []
    if any(e["event"] == "BRUTE_FORCE_SUCCESS" for e in security_log):
        vulnerabilities.append("Brute-force attack succeeded on a demo account")
    if any(e["event"] == "DICT_ATTACK" and "FOUND" in e["detail"] for e in security_log):
        vulnerabilities.append("Dictionary attack found a matching password")
    if any(e["event"] == "ACCOUNT_LOCKED" for e in security_log):
        vulnerabilities.append("Multiple failed login attempts detected (account locked)")

    recommendations = [
        "Use passwords of 12+ characters with mixed case, numbers, and symbols.",
        "Never reuse passwords across different services.",
        "Enable Multi-Factor Authentication (MFA) on all accounts.",
        "Implement account lockout after 3–5 failed attempts.",
        "Use a rate limiter to slow down automated attacks.",
        "Audit and rotate credentials regularly.",
        "Deploy a Web Application Firewall (WAF) for production systems.",
    ]

    # Retrieve latest compliance assessment results from Flask session (educational only)
    try:
        latest_comp = session.get("latest_compliance")
    except RuntimeError:
        latest_comp = None

    if not latest_comp:
        latest_comp = {
            "score": "—",
            "gaps_count": 0,
            "status": "UNASSESSED",
            "type": "None"
        }

    return {
        "risk_level":      risk_level,
        "total_events":    len(security_log),
        "high_events":     len(high_events),
        "medium_events":   len(medium_events),
        "vulnerabilities": vulnerabilities,
        "recommendations": recommendations,
        "recent_log":      security_log[-10:][::-1],  # Latest 10, newest first
        "compliance":      latest_comp
    }



# ═══════════════════════════════════════════════════════════════
# COMPLIANCE — FRAMEWORK POLICY COMPARISON CONFIGURATION (TASK 1)
# ═══════════════════════════════════════════════════════════════

FRAMEWORK_POLICY_GUIDANCE = {
    "nist": {
        "name": "NIST SP 800-63B",
        "philosophy": "Focuses on user usability and length, discouraging arbitrary complexity rules and expiration unless compromised.",
        "policies": {
            "min_length": {
                "value": "8",
                "status": "Requirement",
                "notes": "Memorized secrets SHALL be at least 8 characters. Verifiers SHOULD support up to 64+ characters to encourage passphrases.",
                "source_ref": "NIST SP 800-63B Section 5.1.1.2"
            },
            "history_count": {
                "value": "N/A",
                "status": "Guideline",
                "notes": "Recommends NOT requiring users to select memorized secrets different from previously used ones (discourages history checks).",
                "source_ref": "NIST SP 800-63B Section 5.1.1.2"
            },
            "complexity_enabled": {
                "value": "Disabled",
                "status": "Guideline",
                "notes": "Recommends NOT imposing complexity rules (uppercase/lowercase/digits/symbols) due to predictable user substitutions.",
                "source_ref": "NIST SP 800-63B Section 5.1.1.2"
            },
            "expiration_days": {
                "value": "Disabled",
                "status": "Guideline",
                "notes": "Recommends NOT requiring memorized secrets to be changed arbitrarily (periodic rotation is discouraged).",
                "source_ref": "NIST SP 800-63B Section 5.1.1.2"
            },
            "min_age_days": {
                "value": "N/A",
                "status": "N/A",
                "notes": "Not explicitly specified or regulated in NIST SP 800-63B.",
                "source_ref": "NIST SP 800-63B"
            },
            "session_timeout_mins": {
                "value": "30",
                "status": "Recommendation",
                "notes": "Enforce idle session timeout of at most 30 minutes for normal users.",
                "source_ref": "NIST SP 800-63B Section 7.2"
            },
            "inactive_disable_days": {
                "value": "N/A",
                "status": "Guideline",
                "notes": "Recommends deactivation or suspension of inactive accounts, but no specific day count is prescribed.",
                "source_ref": "NIST SP 800-63B Section 5.2.2"
            },
            "lockout_threshold": {
                "value": "10",
                "status": "Recommendation",
                "notes": "Lockout or rate-limiting throttling threshold SHOULD be at most 10 consecutive failed attempts.",
                "source_ref": "NIST SP 800-63B Section 5.2.2"
            }
        }
    },
    "pci_dss": {
        "name": "PCI DSS v4.0",
        "philosophy": "Defines prescriptive regulatory security requirements for cardholder data environments, balancing complexity with session management.",
        "policies": {
            "min_length": {
                "value": "12",
                "status": "Requirement",
                "notes": "Minimum length of at least 12 characters (or 8 characters if system doesn't support 12).",
                "source_ref": "PCI DSS v4.0 Requirement 8.3.6"
            },
            "history_count": {
                "value": "4",
                "status": "Requirement",
                "notes": "Prevent user from submitting password same as last 4 passwords used.",
                "source_ref": "PCI DSS v4.0 Requirement 8.3.6"
            },
            "complexity_enabled": {
                "value": "Enabled",
                "status": "Requirement",
                "notes": "Must contain both numeric and alphabetic characters.",
                "source_ref": "PCI DSS v4.0 Requirement 8.3.6"
            },
            "expiration_days": {
                "value": "Conditional",
                "status": "Conditional",
                "notes": "Passwords must expire at least once every 90 days ONLY IF MFA is NOT implemented; not required if MFA is active.",
                "source_ref": "PCI DSS v4.0 Requirement 8.3.6.4"
            },
            "min_age_days": {
                "value": "N/A",
                "status": "N/A",
                "notes": "Not explicitly specified or regulated in PCI DSS v4.0.",
                "source_ref": "PCI DSS v4.0"
            },
            "session_timeout_mins": {
                "value": "15",
                "status": "Requirement",
                "notes": "Lock or terminate session after 15 minutes of inactivity.",
                "source_ref": "PCI DSS v4.0 Requirement 8.1.8"
            },
            "inactive_disable_days": {
                "value": "90",
                "status": "Requirement",
                "notes": "Deactivate or remove inactive user accounts within 90 days of inactivity.",
                "source_ref": "PCI DSS v4.0 Requirement 8.1.4"
            },
            "lockout_threshold": {
                "value": "10",
                "status": "Requirement",
                "notes": "Lock out user ID after not more than 10 consecutive failed attempts.",
                "source_ref": "PCI DSS v4.0 Requirement 8.1.6"
            }
        }
    },
    "cis": {
        "name": "CIS Controls v8",
        "philosophy": "Provides prioritized, platform-agnostic cybersecurity safeguards emphasizing length and lockout protection to counter automated attacks.",
        "policies": {
            "min_length": {
                "value": "14",
                "status": "Recommendation",
                "notes": "Recommends minimum length of 14 characters.",
                "source_ref": "CIS Controls v8 Safeguard 6.2"
            },
            "history_count": {
                "value": "N/A",
                "status": "Guideline",
                "notes": "CIS discourages tracking password history when long passphrases and MFA are utilized.",
                "source_ref": "CIS Controls v8"
            },
            "complexity_enabled": {
                "value": "Disabled",
                "status": "Guideline",
                "notes": "Complexity is not required when length is at least 14 characters and MFA is deployed.",
                "source_ref": "CIS Controls v8"
            },
            "expiration_days": {
                "value": "Disabled",
                "status": "Recommendation",
                "notes": "Recommends not requiring periodic password changes.",
                "source_ref": "CIS Controls v8 Safeguard 6.2"
            },
            "min_age_days": {
                "value": "N/A",
                "status": "N/A",
                "notes": "Not explicitly specified in CIS Controls v8.",
                "source_ref": "CIS Controls v8"
            },
            "session_timeout_mins": {
                "value": "15",
                "status": "Recommendation",
                "notes": "Lock workstation or device after a maximum of 15 minutes of inactivity.",
                "source_ref": "CIS Controls v8 Safeguard 4.11"
            },
            "inactive_disable_days": {
                "value": "45",
                "status": "Recommendation",
                "notes": "Deactivate inactive accounts after 45 days of inactivity.",
                "source_ref": "CIS Controls v8 Safeguard 5.3"
            },
            "lockout_threshold": {
                "value": "5",
                "status": "Recommendation",
                "notes": "Lock account out after a maximum of 5 unsuccessful attempts.",
                "source_ref": "CIS Controls v8 Safeguard 6.3"
            }
        }
    }
}


# ═══════════════════════════════════════════════════════════════
# COMPLIANCE ENGINE (EDUCATIONAL ASSESSMENT)
# ═══════════════════════════════════════════════════════════════

def check_complexity_stats(password: str) -> tuple:
    """Helper to check complexity categories for a password."""
    has_upper = bool(re.search(r"[A-Z]", password))
    has_lower = bool(re.search(r"[a-z]", password))
    has_digit = bool(re.search(r"\d", password))
    has_special = bool(re.search(r"[!@#$%^&*()_+\-=\[\]{};':\"\\|,.<>\/?]", password))
    count = sum([has_upper, has_lower, has_digit, has_special])
    return has_upper, has_lower, has_digit, has_special, count


def assess_password_compliance(password: str) -> dict:
    """
    Assess a password against educational interpretations of common guidelines.
    NOTE: All results are for educational alignment/gap assessment only.
    """
    if not password:
        return {
            "score": 0,
            "status": "FAIL",
            "frameworks": {},
            "recommendations": ["Password cannot be empty."]
        }

    length = len(password)
    not_common = password.lower() not in COMMON_PASSWORDS
    has_upper, has_lower, has_digit, has_special, comp_count = check_complexity_stats(password)

    # 1. NIST SP 800-63B Baseline
    nist_rules = [
        {"rule": "Minimum length of at least 8 characters", "passed": length >= 8},
        {"rule": "Not on blacklist of commonly used passwords", "passed": not_common}
    ]
    nist_passed = all(r["passed"] for r in nist_rules)
    nist_status = "PASS" if nist_passed else "FAIL"
    nist_score = 100 if nist_passed else 0

    # 2. CIS Benchmark Baseline
    cis_rules = [
        {"rule": "Minimum length of at least 14 characters", "passed": length >= 14},
        {"rule": "Complexity (at least 3 of 4 categories: uppercase, lowercase, numbers, symbols)", "passed": comp_count >= 3}
    ]
    cis_status = "FAIL"
    if length >= 14 and comp_count >= 3:
        cis_status = "PASS"
        cis_score = 100
    elif length >= 8:
        cis_status = "PARTIAL"
        cis_score = 50
    else:
        cis_score = 0

    # 3. PCI DSS v4.0 Baseline
    pci_rules = [
        {"rule": "Minimum length of at least 12 characters", "passed": length >= 12},
        {"rule": "Contains both alphabetic (letters) and numeric (numbers) characters", "passed": (has_upper or has_lower) and has_digit}
    ]
    pci_passed = all(r["passed"] for r in pci_rules)
    pci_status = "FAIL"
    if pci_passed:
        pci_status = "PASS"
        pci_score = 100
    elif length >= 8 and ((has_upper or has_lower) and has_digit):
        pci_status = "PARTIAL"
        pci_score = 50
    else:
        pci_score = 0

    # 4. Windows / Active Directory Baseline
    win_rules = [
        {"rule": "Minimum length of at least 7 characters", "passed": length >= 7},
        {"rule": "Complexity (at least 3 of 4 categories: uppercase, lowercase, numbers, symbols)", "passed": comp_count >= 3}
    ]
    win_status = "FAIL"
    if length >= 7 and comp_count >= 3:
        win_status = "PASS"
        win_score = 100
    elif length >= 7:
        win_status = "PARTIAL"
        win_score = 50
    else:
        win_score = 0

    # 5. AWS IAM Baseline
    aws_rules = [
        {"rule": "Minimum length of at least 12 characters", "passed": length >= 12},
        {"rule": "Complexity (at least 3 of 4 categories: uppercase, lowercase, numbers, symbols)", "passed": comp_count >= 3}
    ]
    aws_status = "FAIL"
    if length >= 12 and comp_count >= 3:
        aws_status = "PASS"
        aws_score = 100
    elif length >= 8 and comp_count >= 3:
        aws_status = "PARTIAL"
        aws_score = 50
    else:
        aws_score = 0

    frameworks = {
        "NIST SP 800-63B": {"status": nist_status, "score": nist_score, "findings": nist_rules},
        "CIS Baseline": {"status": cis_status, "score": cis_score, "findings": cis_rules},
        "PCI DSS v4.0": {"status": pci_status, "score": pci_score, "findings": pci_rules},
        "Windows / Active Directory": {"status": win_status, "score": win_score, "findings": win_rules},
        "AWS IAM": {"status": aws_status, "score": aws_score, "findings": aws_rules}
    }

    scores = [nist_score, cis_score, pci_score, win_score, aws_score]
    overall_score = int(sum(scores) / len(scores))
    overall_status = "PASS" if overall_score == 100 else "PARTIAL" if overall_score >= 50 else "FAIL"

    # Build recommendations
    recs = []
    if length < 14:
        recs.append("Increase password length to 14+ characters to meet CIS benchmark alignment.")
    elif length < 12:
        recs.append("Increase password length to 12+ characters to meet PCI DSS and AWS IAM alignment.")
    if comp_count < 3:
        recs.append("Add uppercase letters, numbers, or symbols to satisfy complexity expectations of CIS, Active Directory, and AWS IAM.")
    if not not_common:
        recs.append("Choose a password that does not appear on common password blacklists to meet NIST alignment.")

    if not recs:
        recs.append("Excellent! The password is aligned with all evaluated compliance frameworks.")

    return {
        "score": overall_score,
        "status": overall_status,
        "frameworks": frameworks,
        "recommendations": recs
    }


def assess_policy_compliance(policy: dict) -> dict:
    """
    Assess a custom password policy configuration against educational framework baselines.
    """
    min_length = int(policy.get("min_length", 8))
    req_upper = bool(policy.get("require_uppercase", False))
    req_lower = bool(policy.get("require_lowercase", False))
    req_number = bool(policy.get("require_numbers", False))
    req_special = bool(policy.get("require_special", False))
    rot_enabled = bool(policy.get("rotation_enabled", False))
    rot_days = int(policy.get("rotation_days", 90))
    hist_count = int(policy.get("history_count", 0))
    lock_threshold = int(policy.get("lockout_threshold", 0))

    complexity_enabled_count = sum([req_upper, req_lower, req_number, req_special])

    # 1. NIST SP 800-63B
    nist_rules = [
        {"rule": "Minimum length of at least 8 characters", "passed": min_length >= 8},
        {"rule": "No arbitrary password rotation (NIST discourages periodic changes)", "passed": not rot_enabled},
        {"rule": "Account lockout/throttling threshold configured", "passed": lock_threshold > 0}
    ]
    nist_passed = all(r["passed"] for r in nist_rules)
    nist_status = "PASS" if nist_passed else "FAIL"
    nist_score = 100 if nist_passed else 0

    # 2. CIS Baseline
    cis_rules = [
        {"rule": "Minimum length of at least 14 characters", "passed": min_length >= 14},
        {"rule": "Complexity required (at least 3 categories enabled)", "passed": complexity_enabled_count >= 3},
        {"rule": "Lockout threshold configured and is <= 10 attempts", "passed": 0 < lock_threshold <= 10}
    ]
    cis_passed = all(r["passed"] for r in cis_rules)
    cis_status = "FAIL"
    if cis_passed:
        cis_status = "PASS"
        cis_score = 100
    elif min_length >= 8 and complexity_enabled_count >= 3:
        cis_status = "PARTIAL"
        cis_score = 50
    else:
        cis_score = 0

    # 3. PCI DSS v4.0 Baseline
    pci_rules = [
        {"rule": "Minimum length of at least 12 characters", "passed": min_length >= 12},
        {"rule": "Requires both numeric (numbers) and alphabetic (letters) categories", "passed": req_number and (req_upper or req_lower)},
        {"rule": "Remembers password history of at least 4 past passwords", "passed": hist_count >= 4},
        {"rule": "Lockout threshold configured and is <= 10 attempts", "passed": 0 < lock_threshold <= 10}
    ]
    pci_passed = all(r["passed"] for r in pci_rules)
    pci_status = "FAIL"
    if pci_passed:
        pci_status = "PASS"
        pci_score = 100
    elif min_length >= 8 and (req_number and (req_upper or req_lower)):
        pci_status = "PARTIAL"
        pci_score = 50
    else:
        pci_score = 0

    # 4. Windows / Active Directory Baseline
    win_rules = [
        {"rule": "Minimum length of at least 7 characters", "passed": min_length >= 7},
        {"rule": "Complexity enabled (at least 3 categories required)", "passed": complexity_enabled_count >= 3},
        {"rule": "Password history count is at least 24 (AD Default)", "passed": hist_count >= 24},
        {"rule": "Password rotation maximum age configured and is <= 42 days (AD Default)", "passed": rot_enabled and rot_days <= 42},
        {"rule": "Lockout threshold configured and is <= 10 attempts (Recommended)", "passed": 0 < lock_threshold <= 10}
    ]
    win_passed_count = sum(1 for r in win_rules if r["passed"])
    if win_passed_count == len(win_rules):
        win_status = "PASS"
        win_score = 100
    elif min_length >= 7 and complexity_enabled_count >= 3:
        win_status = "PARTIAL"
        win_score = 50
    else:
        win_status = "FAIL"
        win_score = 0

    # 5. AWS IAM Baseline
    aws_rules = [
        {"rule": "Minimum length of at least 12 characters", "passed": min_length >= 12},
        {"rule": "Complexity enabled (at least 3 categories required)", "passed": complexity_enabled_count >= 3}
    ]
    aws_passed = all(r["passed"] for r in aws_rules)
    aws_status = "FAIL"
    if aws_passed:
        aws_status = "PASS"
        aws_score = 100
    elif min_length >= 8 and complexity_enabled_count >= 3:
        aws_status = "PARTIAL"
        aws_score = 50
    else:
        aws_score = 0

    frameworks = {
        "NIST SP 800-63B": {"status": nist_status, "score": nist_score, "findings": nist_rules},
        "CIS Baseline": {"status": cis_status, "score": cis_score, "findings": cis_rules},
        "PCI DSS v4.0": {"status": pci_status, "score": pci_score, "findings": pci_rules},
        "Windows / Active Directory": {"status": win_status, "score": win_score, "findings": win_rules},
        "AWS IAM": {"status": aws_status, "score": aws_score, "findings": aws_rules}
    }

    scores = [nist_score, cis_score, pci_score, win_score, aws_score]
    overall_score = int(sum(scores) / len(scores))
    overall_status = "PASS" if overall_score == 100 else "PARTIAL" if overall_score >= 50 else "FAIL"

    # Build recommendations
    recs = []
    if min_length < 14:
        recs.append("Increase minimum password length to 14+ characters to align with CIS benchmarks.")
    elif min_length < 12:
        recs.append("Increase minimum password length to 12+ characters to align with PCI DSS and AWS IAM.")
    if complexity_enabled_count < 3:
        recs.append("Enable at least 3 complexity categories (upper, lower, digit, special) to align with CIS, Windows/AD, and AWS IAM.")
    if rot_enabled:
        recs.append("Disable periodic password rotation to align with modern NIST SP 800-63B recommendations (unless compromised).")
    if not rot_enabled or rot_days > 42:
        recs.append("For Windows / AD compliance, enable rotation and set maximum password age to 42 days or fewer.")
    if hist_count < 24:
        recs.append("For Windows / AD compliance, set password history to remember at least 24 passwords.")
    elif hist_count < 4:
        recs.append("For PCI DSS compliance, set password history to remember at least 4 passwords.")
    if lock_threshold == 0:
        recs.append("Enable an account lockout threshold (e.g. 5-10 attempts) to prevent brute force attacks.")
    elif lock_threshold > 10:
        recs.append("Reduce account lockout threshold to 10 or fewer attempts to align with PCI DSS and CIS recommendations.")

    if not recs:
        recs.append("Excellent! The custom policy configuration is fully aligned with all evaluated compliance baselines.")

    return {
        "score": overall_score,
        "status": overall_status,
        "frameworks": frameworks,
        "recommendations": recs
    }


# ═══════════════════════════════════════════════════════════════
# SECURITY — HTTP RESPONSE HEADERS
# ═══════════════════════════════════════════════════════════════

@app.after_request
def add_security_headers(response):
    """
    Add HTTP security headers to every response.

    Content-Security-Policy decisions:
      - script-src allows 'self' + cdnjs.cloudflare.com (Chart.js CDN used in index.html)
      - style-src allows 'self' + fonts.googleapis.com + 'unsafe-inline'
        ('unsafe-inline' is required because Google Fonts injects inline <style> elements)
      - font-src allows 'self' + fonts.gstatic.com (actual font files served from gstatic)
      - connect-src allows 'self' only (all /api/... calls are same-origin)
      - img-src allows 'self' + data: (for any base64 inline images)
      - frame-ancestors 'none' mirrors X-Frame-Options: DENY

    HSTS (Strict-Transport-Security):
      - Only sent in production (IS_PRODUCTION=True) to avoid breaking HTTP localhost.
      - max-age=31536000 = 1 year; includeSubDomains is recommended for production.
    """
    # Prevent MIME-type sniffing (browser must use declared Content-Type)
    response.headers["X-Content-Type-Options"] = "nosniff"

    # Prevent the page from being embedded in iframes (clickjacking protection)
    response.headers["X-Frame-Options"] = "DENY"

    # Control how much referrer information is sent with requests
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"

    # Restrict access to browser APIs (camera, microphone, geolocation, etc.)
    response.headers["Permissions-Policy"] = (
        "geolocation=(), microphone=(), camera=(), payment=(), usb=()"
    )

    # Content Security Policy — carefully crafted for the existing frontend
    csp = (
        "default-src 'self'; "
        "script-src 'self' https://cdnjs.cloudflare.com; "
        "style-src 'self' https://fonts.googleapis.com 'unsafe-inline'; "
        "font-src 'self' https://fonts.gstatic.com; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "frame-ancestors 'none'"
    )
    response.headers["Content-Security-Policy"] = csp

    # HTTP Strict Transport Security — production only (HTTPS environments)
    # Never add HSTS on HTTP localhost: it would permanently break the browser's
    # ability to connect via HTTP, even after you switch back to development.
    if IS_PRODUCTION:
        response.headers["Strict-Transport-Security"] = (
            "max-age=31536000; includeSubDomains"
        )

    return response


# ═══════════════════════════════════════════════════════════════
# SECURITY — ERROR HANDLERS
# ═══════════════════════════════════════════════════════════════

@app.errorhandler(Exception)
def handle_unexpected_error(e):
    """
    Global exception handler for unexpected server errors.

    IMPORTANT: This handler deliberately passes through HTTPException subclasses
    (400, 401, 403, 404, 429, etc.) without modification.  Only genuine,
    unexpected Python exceptions are caught and converted to a safe 500 response,
    so that internal stack traces and implementation details are never exposed
    to the client in production.

    Existing correct HTTP status codes set by the route handlers are preserved.
    """
    # Pass through intentional HTTP errors (Werkzeug/Flask HTTP exceptions)
    if isinstance(e, HTTPException):
        return e

    # Log the unexpected error event (but NOT the exception details in the response)
    log_event("INTERNAL_ERROR", "Unexpected server error occurred", "high")

    # Return a safe, generic error message — no stack trace, no implementation details
    return jsonify({
        "error": "An internal server error occurred. Please try again later."
    }), 500


@app.errorhandler(413)
def handle_payload_too_large(e):
    """Handle oversized payloads exceeding MAX_CONTENT_LENGTH."""
    log_event("PAYLOAD_TOO_LARGE", "Request body exceeded maximum allowed size (1MB)", "medium", outcome="BLOCKED", module="CORE")
    return jsonify({
        "error": "Payload too large. Maximum allowed size is 1MB.",
        "success": False
    }), 413


@app.before_request
def verify_csrf():
    """Verify CSRF token and Same-Origin on state-changing requests."""
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return None
    # Bypassed during automated test runners when app.config["TESTING"] is True
    if app.config.get("TESTING"):
        return None

    # Validate X-CSRF-Token header if token is in session
    csrf_header = request.headers.get("X-CSRF-Token")
    expected_token = session.get("csrf_token")
    if expected_token and csrf_header:
        if not secrets.compare_digest(csrf_header, expected_token):
            log_event("CSRF_REJECTED", "Invalid CSRF token on state-changing request", "high", outcome="BLOCKED", module="CORE")
            return jsonify({"error": "Invalid CSRF token", "success": False}), 403

    # If active session exists, state-changing requests must include CSRF token or custom AJAX header
    if expected_token and not csrf_header and request.headers.get("X-Requested-With") != "XMLHttpRequest":
        log_event("CSRF_REJECTED", "Missing CSRF verification header on state-changing request", "high", outcome="BLOCKED", module="CORE")
        return jsonify({"error": "Missing CSRF token", "success": False}), 403

    # Validate Origin header if present (anti-cross-site form submission)
    origin = request.headers.get("Origin")
    if origin:
        host = request.headers.get("Host")
        origin_host = origin.split("://")[-1].split(":")[0]
        host_name = host.split(":")[0] if host else ""
        if host_name and origin_host != host_name:
            log_event("CSRF_ORIGIN_MISMATCH", f"Origin '{origin}' does not match host '{host}'", "high", outcome="BLOCKED", module="CORE")
            return jsonify({"error": "Cross-origin request blocked", "success": False}), 403

    # Validate Referer header if present and Origin is absent
    referer = request.headers.get("Referer")
    if not origin and referer:
        host = request.headers.get("Host")
        try:
            referer_host = referer.split("://")[-1].split("/")[0].split(":")[0]
            host_name = host.split(":")[0] if host else ""
            if host_name and referer_host != host_name:
                log_event("CSRF_REFERER_MISMATCH", f"Referer '{referer}' does not match host '{host}'", "high", outcome="BLOCKED", module="CORE")
                return jsonify({"error": "Cross-origin request blocked", "success": False}), 403
        except Exception:
            pass

    return None


# ═══════════════════════════════════════════════════════════════
# FLASK ROUTES
# ═══════════════════════════════════════════════════════════════

@app.route("/")
def index():
    """Render the main single-page application with a fresh session CSRF token."""
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(24)
    return render_template("index.html", csrf_token=session["csrf_token"])


@app.route("/api/csrf-token", methods=["GET"])
def api_csrf_token():
    """Return active session CSRF token."""
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(24)
    return jsonify({"csrf_token": session["csrf_token"]})


# ── Password Analysis ──────────────────────────────────────────
@app.route("/api/password/analyse", methods=["POST"])
def api_password_analyse():
    if not request.is_json:
        return jsonify({"error": "Content-Type must be application/json"}), 400
    data = request.get_json()
    if not data or not isinstance(data, dict):
        return jsonify({"error": "Malformed or missing JSON body"}), 400
        
    password = data.get("password")
    if password is None:
        return jsonify({"error": "No password provided"}), 400
    if not isinstance(password, str):
        return jsonify({"error": "Password must be a string"}), 400
    if password == "":
        return jsonify({"error": "Password cannot be empty"}), 400
    if len(password) > 1024:
        return jsonify({"error": "Password exceeds maximum permitted length (1024 characters)"}), 400
        
    result = analyse_password(password)
    log_event("PASSWORD_CHECK", f"Password analysed — strength: {result['strength']}", "low")
    return jsonify(result)


# ── Auth Testing ───────────────────────────────────────────────
@app.route("/api/auth/brute-force", methods=["POST"])
@rate_limit("brute-force")
def api_brute_force():
    if not request.is_json:
        return jsonify({"error": "Content-Type must be application/json"}), 400
    data = request.get_json()
    if not data or not isinstance(data, dict):
        return jsonify({"error": "Malformed or missing JSON body"}), 400
        
    username = data.get("username", "bob")
    if not username or not isinstance(username, str):
        return jsonify({"error": "Missing or invalid username parameter"}), 400
        
    attempts_raw = data.get("attempts", 10)
    if attempts_raw is None:
        attempts = 10
    else:
        try:
            attempts = int(attempts_raw)
        except (ValueError, TypeError):
            return jsonify({"error": "Attempts must be an integer"}), 400
            
    if attempts <= 0:
        return jsonify({"error": "Attempts must be a positive integer"}), 400
        
    attempts = min(attempts, 20)  # Cap for performance
    
    result = simulate_brute_force(username, attempts)
    if "error" in result:
        # If locked out, return HTTP 403 Forbidden
        if "locked" in result.get("reason", "").lower() or result.get("locked"):
            return jsonify(result), 403
        return jsonify(result), 400
        
    return jsonify(result)


@app.route("/api/auth/dictionary", methods=["POST"])
@rate_limit("dictionary")
def api_dictionary():
    if not request.is_json:
        return jsonify({"error": "Content-Type must be application/json"}), 400
    data = request.get_json()
    if not data or not isinstance(data, dict):
        return jsonify({"error": "Malformed or missing JSON body"}), 400
        
    username = data.get("username", "charlie")
    if not username or not isinstance(username, str):
        return jsonify({"error": "Missing or invalid username parameter"}), 400
        
    result = simulate_dictionary_attack(username)
    if "error" in result:
        # If locked out, return HTTP 403 Forbidden
        if "locked" in result.get("verdict", "").lower() or result.get("locked"):
            return jsonify(result), 403
        return jsonify(result), 400
        
    return jsonify(result)


@app.route("/api/auth/accounts", methods=["GET"])
def api_accounts():
    """Return demo account names (not passwords) for the UI."""
    return jsonify({"accounts": list(DEMO_ACCOUNTS.keys())})


@app.route("/api/auth/reset", methods=["POST"])
def api_reset_accounts():
    """Reset all demo accounts (unlock them)."""
    for acc in DEMO_ACCOUNTS.values():
        acc["locked"]   = False
        acc["attempts"] = 0
    log_event("ACCOUNTS_RESET", "All demo accounts unlocked", "low")
    return jsonify({"message": "All accounts reset."})


# ── MFA ────────────────────────────────────────────────────────
@app.route("/api/mfa/verify-password", methods=["POST"])
@rate_limit("mfa-verify-password")
def api_mfa_verify_password():
    if not request.is_json:
        return jsonify({"error": "Content-Type must be application/json"}), 400
    data = request.get_json()
    if not data or not isinstance(data, dict):
        return jsonify({"error": "Malformed or missing JSON body"}), 400
        
    username = data.get("username", "")
    password = data.get("password", "")
    
    if not username or not isinstance(username, str):
        return jsonify({"error": "Missing or invalid username parameter"}), 400
    if password is None or not isinstance(password, str):
        return jsonify({"error": "Missing or invalid password parameter"}), 400
        
    result = verify_password_for_mfa(username, password)
    
    if not result.get("success"):
        if "Email delivery is not configured" in result.get("message", ""):
            return jsonify(result), 500
        if "locked" in result.get("message", ""):
            return jsonify(result), 403
        if "User not found" in result.get("message", ""):
            return jsonify(result), 400
        return jsonify(result), 401
        
    return jsonify(result)


@app.route("/api/mfa/verify-otp", methods=["POST"])
@rate_limit("mfa-verify-otp")
def api_mfa_verify_otp():
    if not request.is_json:
        return jsonify({"error": "Content-Type must be application/json"}), 400
    data = request.get_json()
    if not data or not isinstance(data, dict):
        return jsonify({"error": "Malformed or missing JSON body"}), 400
        
    otp = data.get("otp", "")
    if otp is None or not isinstance(otp, str):
        return jsonify({"error": "Missing or invalid OTP parameter"}), 400
        
    result = verify_otp(otp)
    
    if not result.get("success"):
        if "expired" in result.get("message", "").lower():
            return jsonify(result), 401
        if "maximum attempts exceeded" in result.get("message", "").lower() or "limit exceeded" in result.get("message", "").lower():
            return jsonify(result), 403
        return jsonify(result), 401
        
    return jsonify(result)


# ── Compliance (Educational) ───────────────────────────────────

@app.route("/api/compliance/frameworks", methods=["GET"])
def api_compliance_frameworks():
    """Return expectations/baselines for the 5 compliance frameworks for UI display."""
    return jsonify({
        "frameworks": [
            {
                "name": "NIST SP 800-63B Guidelines",
                "focus": "User-centric usability & security",
                "rules": [
                    "Minimum length of at least 8 characters",
                    "Checks against common password blacklists",
                    "Complexity rules discouraged",
                    "Periodic password rotation discouraged"
                ]
            },
            {
                "name": "CIS Baseline",
                "focus": "Strong password configuration standard",
                "rules": [
                    "Minimum length of at least 14 characters",
                    "Requires complexity (at least 3 of 4 categories)",
                    "Lockout threshold <= 10 attempts"
                ]
            },
            {
                "name": "PCI DSS v4.0 Baseline",
                "focus": "Payment card industry security",
                "rules": [
                    "Minimum length of at least 12 characters",
                    "Contains both numeric and alphabetic characters",
                    "Password history of at least 4 past passwords",
                    "Lockout threshold <= 10 attempts"
                ]
            },
            {
                "name": "Windows / Active Directory",
                "focus": "Enterprise directory configuration defaults",
                "rules": [
                    "Minimum length of at least 7 characters",
                    "Requires complexity (at least 3 of 4 categories)",
                    "Password history of at least 24 (Default)",
                    "Password maximum age <= 42 days (Default)",
                    "Lockout threshold <= 10 attempts (Recommended)"
                ]
            },
            {
                "name": "AWS IAM Defaults",
                "focus": "Cloud infrastructure access control",
                "rules": [
                    "Minimum length of at least 12 characters",
                    "Requires complexity (at least 3 of 4 categories)"
                ]
            }
        ]
    })


@app.route("/api/compliance/assess-password", methods=["POST"])
def api_assess_password():
    """Assess password compliance against supported guidelines without saving plaintext."""
    if not request.is_json:
        return jsonify({"error": "Content-Type must be application/json"}), 400
    data = request.get_json()
    if not data or not isinstance(data, dict):
        return jsonify({"error": "Malformed or missing JSON body"}), 400

    password = data.get("password")
    if password is None or not isinstance(password, str):
        return jsonify({"error": "Missing or invalid password parameter"}), 400
    if password == "":
        return jsonify({"error": "Password cannot be empty"}), 400

    res = assess_password_compliance(password)

    # Count gaps (failed rules)
    gaps_count = 0
    for fw in res["frameworks"].values():
        for rule in fw["findings"]:
            if not rule["passed"]:
                gaps_count += 1

    # Save to session for dashboard integration (password itself is never stored)
    session["latest_compliance"] = {
        "score":           res["score"],
        "gaps_count":      gaps_count,
        "status":          res["status"],
        "type":            "Password",
        "recommendations": res.get("recommendations", []),
        "timestamp":       datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "disclaimer":      "Educational Alignment / Gap Assessment — Not Official Compliance Certification."
    }


    # Log event safely (never log the actual password!)
    log_event(
        "COMPLIANCE_PW_ASSESSED",
        f"Password assessed for compliance. Score: {res['score']}% (Gaps: {gaps_count})",
        "low"
    )

    return jsonify(res)


@app.route("/api/compliance/assess-policy", methods=["POST"])
def api_assess_policy():
    """Assess custom policy alignment against compliance frameworks."""
    if not request.is_json:
        return jsonify({"error": "Content-Type must be application/json"}), 400
    data = request.get_json()
    if not data or not isinstance(data, dict):
        return jsonify({"error": "Malformed or missing JSON body"}), 400

    # Validation
    try:
        policy = {
            "min_length": int(data.get("min_length", 8)),
            "require_uppercase": bool(data.get("require_uppercase", False)),
            "require_lowercase": bool(data.get("require_lowercase", False)),
            "require_numbers": bool(data.get("require_numbers", False)),
            "require_special": bool(data.get("require_special", False)),
            "rotation_enabled": bool(data.get("rotation_enabled", False)),
            "rotation_days": int(data.get("rotation_days", 90)),
            "history_count": int(data.get("history_count", 0)),
            "lockout_threshold": int(data.get("lockout_threshold", 0))
        }
    except (ValueError, TypeError):
        return jsonify({"error": "Invalid policy configuration parameter types"}), 400

    res = assess_policy_compliance(policy)

    # Count gaps (failed rules)
    gaps_count = 0
    for fw in res["frameworks"].values():
        for rule in fw["findings"]:
            if not rule["passed"]:
                gaps_count += 1

    # Save to session for dashboard integration
    session["latest_compliance"] = {
        "score":           res["score"],
        "gaps_count":      gaps_count,
        "status":          res["status"],
        "type":            "Policy Configuration",
        "recommendations": res.get("recommendations", []),
        "timestamp":       datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "disclaimer":      "Educational Alignment / Gap Assessment — Not Official Compliance Certification."
    }


    log_event(
        "COMPLIANCE_POLICY_ASSESSED",
        f"Custom policy configuration assessed. Score: {res['score']}% (Gaps: {gaps_count})",
        "low"
    )

    return jsonify(res)



@app.route("/api/compliance/framework-comparison", methods=["GET"])
def api_framework_comparison():
    """Return Task 1 frameworks comparison for NIST, PCI DSS, and CIS."""
    policies_def = [
        ("Minimum password length", "min_length"),
        ("Password history (number)", "history_count"),
        ("Complexity", "complexity_enabled"),
        ("Password expiration (days)", "expiration_days"),
        ("Minimum password age (days)", "min_age_days"),
        ("Session idle timeout (minutes)", "session_timeout_mins"),
        ("Disable inactive accounts (days)", "inactive_disable_days"),
        ("Account lockout threshold (attempts)", "lockout_threshold")
    ]
    
    policies_list = []
    for label, key in policies_def:
        policy_item = {
            "name": label,
            "key": key,
            "nist": FRAMEWORK_POLICY_GUIDANCE["nist"]["policies"][key],
            "pci_dss": FRAMEWORK_POLICY_GUIDANCE["pci_dss"]["policies"][key],
            "cis": FRAMEWORK_POLICY_GUIDANCE["cis"]["policies"][key]
        }
        policies_list.append(policy_item)
        
    return jsonify({
        "success": True,
        "frameworks": ["NIST", "PCI DSS", "CIS"],
        "policies": policies_list
    })


@app.route("/api/compliance/compare-policy-matrix", methods=["POST"])
def api_compare_policy_matrix():
    """Compare user's current policy settings against NIST, PCI, and CIS baselines."""
    if not request.is_json:
        return jsonify({"error": "Content-Type must be application/json"}), 400
    data = request.get_json()
    if not data or not isinstance(data, dict):
        return jsonify({"error": "Malformed or missing JSON body"}), 400
        
    try:
        min_length = int(data.get("min_length", 8))
        history_count = int(data.get("history_count", 0))
        complexity_enabled = bool(data.get("complexity_enabled", False))
        
        expiration_days = data.get("expiration_days")
        if expiration_days is not None:
            try:
                expiration_days = int(expiration_days)
            except (ValueError, TypeError):
                expiration_days = 0
        else:
            expiration_days = 0
            
        min_age_days = int(data.get("min_age_days", 0))
        session_timeout_mins = int(data.get("session_timeout_mins", 0))
        inactive_disable_days = int(data.get("inactive_disable_days", 0))
        lockout_threshold = int(data.get("lockout_threshold", 0))
    except (ValueError, TypeError):
        return jsonify({"error": "Invalid policy configuration parameter types"}), 400

    results = {}
    
    # 1. NIST Check
    nist_results = {}
    nist_results["min_length"] = "PASS" if min_length >= 8 else "GAP"
    nist_results["history_count"] = "N/A"
    nist_results["complexity_enabled"] = "GAP" if complexity_enabled else "PASS"
    nist_results["expiration_days"] = "GAP" if expiration_days > 0 else "PASS"
    nist_results["min_age_days"] = "N/A"
    nist_results["session_timeout_mins"] = "PASS" if (0 < session_timeout_mins <= 30) else "GAP"
    nist_results["inactive_disable_days"] = "N/A"
    nist_results["lockout_threshold"] = "PASS" if (0 < lockout_threshold <= 10) else "GAP"
    results["nist"] = nist_results

    # 2. PCI DSS Check
    pci_results = {}
    if min_length >= 12:
        pci_results["min_length"] = "PASS"
    elif min_length >= 8:
        pci_results["min_length"] = "PARTIAL"
    else:
        pci_results["min_length"] = "GAP"
    pci_results["history_count"] = "PASS" if history_count >= 4 else "GAP"
    pci_results["complexity_enabled"] = "PASS" if complexity_enabled else "GAP"
    pci_results["expiration_days"] = "N/A"
    pci_results["min_age_days"] = "N/A"
    pci_results["session_timeout_mins"] = "PASS" if (0 < session_timeout_mins <= 15) else "GAP"
    pci_results["inactive_disable_days"] = "PASS" if (0 < inactive_disable_days <= 90) else "GAP"
    pci_results["lockout_threshold"] = "PASS" if (0 < lockout_threshold <= 10) else "GAP"
    results["pci_dss"] = pci_results

    # 3. CIS Check
    cis_results = {}
    if min_length >= 14:
        cis_results["min_length"] = "PASS"
    elif min_length >= 8:
        cis_results["min_length"] = "PARTIAL"
    else:
        cis_results["min_length"] = "GAP"
    cis_results["history_count"] = "N/A"
    cis_results["complexity_enabled"] = "PASS" if not complexity_enabled else "GAP"
    cis_results["expiration_days"] = "GAP" if expiration_days > 0 else "PASS"
    cis_results["min_age_days"] = "N/A"
    cis_results["session_timeout_mins"] = "PASS" if (0 < session_timeout_mins <= 15) else "GAP"
    cis_results["inactive_disable_days"] = "PASS" if (0 < inactive_disable_days <= 45) else "GAP"
    cis_results["lockout_threshold"] = "PASS" if (0 < lockout_threshold <= 5) else "GAP"
    results["cis"] = cis_results

    # Calculate gaps and score for session saving
    gaps_count = 0
    total_checks = 0
    passed_checks = 0
    for fw_res in results.values():
        for field, status in fw_res.items():
            if status != "N/A":
                total_checks += 1
                if status == "PASS":
                    passed_checks += 1
                else:
                    gaps_count += 1
    score = round((passed_checks / total_checks * 100) if total_checks > 0 else 100)

    # Dynamic recommendations
    recs = []
    if min_length < 8:
        recs.append("Increase minimum password length to at least 8 characters (NIST).")
    elif min_length < 12:
        recs.append("Increase minimum password length to at least 12 characters (PCI DSS).")
    elif min_length < 14:
        recs.append("Increase minimum password length to at least 14 characters (CIS).")
    
    if history_count < 4:
        recs.append("Set password history to at least 4 remembered passwords (PCI DSS).")
    
    if session_timeout_mins == 0 or session_timeout_mins > 15:
        recs.append("Configure session idle timeout to 15 minutes or less (CIS/PCI DSS).")
        
    if inactive_disable_days == 0 or inactive_disable_days > 45:
        recs.append("Set inactive account disable period to 45 days or less (CIS).")
        
    if lockout_threshold == 0 or lockout_threshold > 5:
        recs.append("Set account lockout threshold to 5 attempts or less (CIS).")

    if not recs:
        recs.append("Policy is well-aligned with key framework baselines.")

    session["latest_compliance"] = {
        "score":           score,
        "gaps_count":      gaps_count,
        "status":          "PASS" if gaps_count == 0 else ("PARTIAL" if score >= 60 else "FAIL"),
        "type":            "Framework Comparison Simulator",
        "recommendations": recs,
        "timestamp":       datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "disclaimer":      "Educational Alignment / Gap Assessment — Not Official Compliance Certification."
    }

    return jsonify({
        "success": True,
        "results": results
    })




# ═══════════════════════════════════════════════════════════════
# TASK 3 — AWS IAM POLICY BASELINES
# ═══════════════════════════════════════════════════════════════
AWS_IAM_POLICY_BASELINES = {
    "require_uppercase": {
        "label": "Require Uppercase Characters",
        "expected": True,
        "type": "Requirement",
        "explanation": "Enforces at least one uppercase character in passwords.",
        "remediation": "Enable uppercase character requirement in IAM."
    },
    "require_lowercase": {
        "label": "Require Lowercase Characters",
        "expected": True,
        "type": "Requirement",
        "explanation": "Enforces at least one lowercase character in passwords.",
        "remediation": "Enable lowercase character requirement in IAM."
    },
    "require_symbols": {
        "label": "Require Symbols",
        "expected": True,
        "type": "Requirement",
        "explanation": "Enforces at least one non-alphanumeric symbol in passwords.",
        "remediation": "Enable symbols requirement in IAM."
    },
    "require_numbers": {
        "label": "Require Numbers",
        "expected": True,
        "type": "Requirement",
        "explanation": "Enforces at least one numeric character in passwords.",
        "remediation": "Enable numbers requirement in IAM."
    },
    "minimum_password_length": {
        "label": "Minimum Password Length",
        "expected": 12,
        "type": "Requirement",
        "explanation": "AWS IAM supports a minimum length of 6-128. AWS CIS baseline recommends at least 14, while AWS default recommended is 12.",
        "remediation": "Increase the minimum password length setting to 12 or higher."
    },
    "password_reuse_prevention": {
        "label": "Password Reuse Prevention",
        "expected": 5,
        "type": "Recommendation",
        "explanation": "Prevents reuse of previous passwords. AWS best practice recommends remembering at least 5 passwords.",
        "remediation": "Enable password reuse prevention and set it to remember 5 or more passwords."
    },
    "maximum_password_age": {
        "label": "Maximum Password Age",
        "expected": 90,
        "type": "Conditional",
        "explanation": "Enforces rotation. Best practice recommends rotation every 90 days, or disabling rotation (0) if MFA is strictly required on all user accounts.",
        "remediation": "Set maximum password age to 90 days or less, or disable rotation (0) only if MFA is strictly enforced."
    }
}


# ═══════════════════════════════════════════════════════════════
# TASK 2 — ACTIVE DIRECTORY POLICY BASELINES & ASSESSMENT
# ═══════════════════════════════════════════════════════════════

# Each policy entry contains baseline values and comparison metadata for
# NIST SP 800-63B, CIS Controls v8, and PCI DSS v4.0.
# "0" is used where the academic task specifies N/A for a numeric field.
AD_POLICY_BASELINES = {
    "password_history": {
        "label": "Enforce Password History",
        "unit": "passwords remembered",
        "nist": {
            "value": 0,
            "status": "Guideline",
            "direction": "discouraged",
            "notes": "NIST SP 800-63B Section 5.1.1.2 discourages mandatory history checks; focusing instead on length and breach-list screening.",
            "source_ref": "NIST SP 800-63B §5.1.1.2"
        },
        "cis": {
            "value": 24,
            "status": "Recommendation",
            "direction": "min",
            "notes": "CIS Benchmark for Windows recommends remembering at least 24 prior passwords to prevent reuse cycles.",
            "source_ref": "CIS Benchmark – Windows Server, Password Policy"
        },
        "pci_dss": {
            "value": 4,
            "status": "Requirement",
            "direction": "min",
            "notes": "PCI DSS v4.0 Req 8.3.6 requires passwords not to match the last 4 used passwords.",
            "source_ref": "PCI DSS v4.0 Requirement 8.3.6"
        }
    },
    "maximum_password_age": {
        "label": "Maximum Password Age",
        "unit": "days",
        "nist": {
            "value": 0,
            "status": "Guideline",
            "direction": "discouraged",
            "notes": "NIST SP 800-63B Section 5.1.1.2 recommends NOT imposing arbitrary periodic password expiration.",
            "source_ref": "NIST SP 800-63B §5.1.1.2"
        },
        "cis": {
            "value": 60,
            "status": "Recommendation",
            "direction": "max",
            "notes": "CIS Benchmark recommends a maximum password age of 60 days (Windows default was 42 days; CIS reduces it).",
            "source_ref": "CIS Benchmark – Windows Server, Password Policy"
        },
        "pci_dss": {
            "value": 90,
            "status": "Conditional",
            "direction": "max",
            "notes": "PCI DSS v4.0 Req 8.3.6.4 requires passwords to expire within 90 days ONLY if MFA is not in place. With MFA, expiration is not required.",
            "source_ref": "PCI DSS v4.0 Requirement 8.3.6.4"
        }
    },
    "minimum_password_age": {
        "label": "Minimum Password Age",
        "unit": "days",
        "nist": {
            "value": 0,
            "status": "N/A",
            "direction": "none",
            "notes": "Not explicitly specified in NIST SP 800-63B.",
            "source_ref": "NIST SP 800-63B"
        },
        "cis": {
            "value": 1,
            "status": "Recommendation",
            "direction": "min",
            "notes": "CIS Benchmark recommends a minimum password age of at least 1 day to prevent immediate reuse workarounds.",
            "source_ref": "CIS Benchmark – Windows Server, Password Policy"
        },
        "pci_dss": {
            "value": 0,
            "status": "N/A",
            "direction": "none",
            "notes": "Not explicitly specified in PCI DSS v4.0.",
            "source_ref": "PCI DSS v4.0"
        }
    },
    "minimum_password_length": {
        "label": "Minimum Password Length",
        "unit": "characters",
        "nist": {
            "value": 8,
            "status": "Requirement",
            "direction": "min",
            "notes": "NIST SP 800-63B Section 5.1.1.2 requires memorized secrets to be at least 8 characters.",
            "source_ref": "NIST SP 800-63B §5.1.1.2"
        },
        "cis": {
            "value": 14,
            "status": "Recommendation",
            "direction": "min",
            "notes": "CIS Benchmark recommends a minimum of 14 characters for Windows accounts.",
            "source_ref": "CIS Benchmark – Windows Server / CIS Controls v8 Safeguard 6.2"
        },
        "pci_dss": {
            "value": 12,
            "status": "Requirement",
            "direction": "min",
            "notes": "PCI DSS v4.0 Req 8.3.6 requires at least 12 characters (or 8 if the system cannot support 12).",
            "source_ref": "PCI DSS v4.0 Requirement 8.3.6"
        }
    },
    "complexity_enabled": {
        "label": "Password Must Meet Complexity Requirements",
        "unit": "boolean",
        "nist": {
            "value": False,
            "status": "Guideline",
            "direction": "discouraged",
            "notes": "NIST SP 800-63B Section 5.1.1.2 recommends NOT imposing complexity rules due to predictable substitution patterns.",
            "source_ref": "NIST SP 800-63B §5.1.1.2"
        },
        "cis": {
            "value": True,
            "status": "Recommendation",
            "direction": "enabled",
            "notes": "CIS Benchmark recommends complexity requirements be enabled for Windows accounts.",
            "source_ref": "CIS Benchmark – Windows Server, Password Policy"
        },
        "pci_dss": {
            "value": True,
            "status": "Requirement",
            "direction": "enabled",
            "notes": "PCI DSS v4.0 Req 8.3.6 requires passwords to contain both numeric and alphabetic characters.",
            "source_ref": "PCI DSS v4.0 Requirement 8.3.6"
        }
    },
    "reversible_encryption": {
        "label": "Store Passwords Using Reversible Encryption",
        "unit": "boolean",
        "nist": {
            "value": False,
            "status": "Requirement",
            "direction": "disabled",
            "notes": "NIST SP 800-63B requires passwords to be stored using one-way hash functions (e.g. bcrypt, scrypt). Reversible storage is a critical security violation.",
            "source_ref": "NIST SP 800-63B §5.1.1.2"
        },
        "cis": {
            "value": False,
            "status": "Recommendation",
            "direction": "disabled",
            "notes": "CIS Benchmark explicitly requires this setting to be Disabled. Enabling it exposes passwords to decryption if the AD database is compromised.",
            "source_ref": "CIS Benchmark – Windows Server, Password Policy"
        },
        "pci_dss": {
            "value": False,
            "status": "Requirement",
            "direction": "disabled",
            "notes": "PCI DSS v4.0 Req 8.3.1 requires strong cryptography for all passwords. Reversible encryption violates this requirement.",
            "source_ref": "PCI DSS v4.0 Requirement 8.3.1"
        }
    }
}


def _assess_ad_field(key, user_val, fw_data):
    """Return PASS / PARTIAL / GAP / CONDITIONAL / N/A for a single AD policy field against one framework."""
    direction = fw_data["direction"]
    baseline  = fw_data["value"]
    status    = fw_data["status"]

    if status == "Conditional":
        if key == "maximum_password_age":
            # For PCI DSS, max password age must be <= 90 days ONLY IF MFA is NOT used.
            # If user_val is 0 (never expires) or > 90 days, it is CONDITIONAL.
            if user_val == 0 or user_val > baseline:
                return "CONDITIONAL"

    if direction == "none":          # N/A — framework does not specify
        return "N/A"
    if direction == "discouraged":   # NIST-style "do NOT do this"
        if key == "password_history":
            return "N/A"             # Cannot objectively fail for a discouraged practice in numeric form
        if key == "maximum_password_age":
            # NIST discourages expiration; any expiration value is technically a deviation
            return "PASS" if user_val == 0 else "GAP"
        return "N/A"
    if direction == "disabled":      # Must be False / 0
        return "PASS" if not user_val else "GAP"
    if direction == "enabled":       # Must be True
        return "PASS" if user_val else "GAP"
    if direction == "min":           # User value must be >= baseline
        if isinstance(user_val, bool):
            return "PASS" if user_val else "GAP"
        if user_val >= baseline:
            return "PASS"
        if user_val >= (baseline * 0.6):  # within 60 % of target
            return "PARTIAL"
        return "GAP"
    if direction == "max":           # User value must be <= baseline and > 0
        if isinstance(user_val, bool):
            return "N/A"
        if user_val == 0:
            return "N/A"            # Not configured
        return "PASS" if user_val <= baseline else "GAP"
    return "N/A"



def _build_ad_assessment(user_policy: dict) -> dict:
    """
    Compare user's AD policy against NIST, CIS, and PCI DSS baselines.
    Returns per-framework results, overall scores, and remediation recommendations.
    """
    KEYS = list(AD_POLICY_BASELINES.keys())
    FWS  = ["nist", "cis", "pci_dss"]

    fw_results = {fw: {} for fw in FWS}
    fw_scores  = {}
    recommendations = []
    recommended_policy = {}

    for fw in FWS:
        passes = 0
        total  = 0
        for key in KEYS:
            baseline_entry = AD_POLICY_BASELINES[key]
            fw_data        = baseline_entry[fw]
            user_val       = user_policy[key]
            alignment      = _assess_ad_field(key, user_val, fw_data)
            fw_results[fw][key] = {
                "alignment":   alignment,
                "user_value":  user_val,
                "baseline":    fw_data["value"],
                "status":      fw_data["status"],
                "notes":       fw_data["notes"],
                "source_ref":  fw_data["source_ref"]
            }
            if alignment == "PASS":
                passes += 1
                total  += 1
            elif alignment in ("GAP", "PARTIAL"):
                total += 1
            # N/A does not count toward total

        fw_scores[fw] = round((passes / total * 100) if total > 0 else 100)

    # ── Remediation ──
    u = user_policy

    # Reversible encryption — critical
    if u["reversible_encryption"]:
        recommendations.append({
            "priority": "high",
            "message": "🔴 CRITICAL: Disable 'Store passwords using reversible encryption' immediately. "
                       "This setting exposes password hashes to decryption and is rejected by all three frameworks."
        })

    # Password length
    max_req = max(
        AD_POLICY_BASELINES["minimum_password_length"]["nist"]["value"],
        AD_POLICY_BASELINES["minimum_password_length"]["cis"]["value"],
        AD_POLICY_BASELINES["minimum_password_length"]["pci_dss"]["value"]
    )
    if u["minimum_password_length"] < 8:
        recommendations.append({
            "priority": "high",
            "message": f"🔴 Minimum password length is {u['minimum_password_length']} — below the NIST minimum of 8. "
                       "Increase to at least 14 to satisfy CIS guidance."
        })
    elif u["minimum_password_length"] < 12:
        recommendations.append({
            "priority": "high",
            "message": f"🔴 Minimum password length ({u['minimum_password_length']}) does not meet PCI DSS v4.0 (12) or CIS (14) requirements."
        })
    elif u["minimum_password_length"] < 14:
        recommendations.append({
            "priority": "medium",
            "message": f"🟠 Minimum password length ({u['minimum_password_length']}) meets PCI DSS but is below CIS recommendation of 14."
        })

    # Complexity
    if not u["complexity_enabled"]:
        recommendations.append({
            "priority": "medium",
            "message": "🟠 Complexity requirements are disabled. PCI DSS and CIS both recommend enabling them "
                       "(note: NIST discourages complexity rules in favour of length)."
        })

    # Password history
    if u["password_history"] < 4:
        recommendations.append({
            "priority": "high",
            "message": f"🔴 Password history ({u['password_history']}) is below PCI DSS minimum of 4. "
                       "CIS recommends 24 to prevent reuse cycles."
        })
    elif u["password_history"] < 24:
        recommendations.append({
            "priority": "medium",
            "message": f"🟠 Password history ({u['password_history']}) meets PCI DSS (4) but is below the CIS recommendation of 24."
        })

    # Maximum password age
    if u["maximum_password_age"] > 90 and u["maximum_password_age"] != 0:
        recommendations.append({
            "priority": "medium",
            "message": f"🟠 Maximum password age ({u['maximum_password_age']} days) exceeds the PCI DSS conditional limit of 90 days "
                       "(applicable when MFA is not in use). Review your MFA status."
        })
    elif u["maximum_password_age"] == 0:
        recommendations.append({
            "priority": "info",
            "message": "🟢 Password expiration is disabled — aligned with NIST SP 800-63B guidance. "
                       "Ensure breach-detection screening and MFA are active as compensating controls."
        })

    # Minimum password age
    if u["minimum_password_age"] < 1:
        recommendations.append({
            "priority": "info",
            "message": "🟢 Minimum password age of 0 allows immediate re-use. "
                       "CIS recommends at least 1 day to prevent circumventing history requirements."
        })

    if not recommendations:
        recommendations.append({
            "priority": "info",
            "message": "🟢 No critical gaps detected in this configuration."
        })

    # ── Recommended policy ──
    recommended_policy = {
        "password_history":       24,    # CIS recommendation (strictest)
        "maximum_password_age":   0,     # NIST: disable unless MFA not available
        "minimum_password_age":   1,     # CIS: prevent history bypass
        "minimum_password_length": 14,   # CIS recommendation (strictest)
        "complexity_enabled":     True,  # PCI / CIS recommendation
        "reversible_encryption":  False  # All frameworks: must be disabled
    }

    return {
        "success":            True,
        "fw_results":         fw_results,
        "fw_scores":          fw_scores,
        "recommendations":    recommendations,
        "recommended_policy": recommended_policy,
        "disclaimer": (
            "Educational Alignment / Gap Assessment — Not Official Compliance Certification. "
            "Framework requirements may vary by version, implementation scope, and organizational environment."
        )
    }


@app.route("/api/compliance/ad-policy-baselines", methods=["GET"])
def api_ad_policy_baselines():
    """Return the AD policy baseline comparison structure for NIST, CIS, and PCI DSS."""
    policies = []
    for key, entry in AD_POLICY_BASELINES.items():
        policies.append({
            "key":    key,
            "label":  entry["label"],
            "unit":   entry["unit"],
            "nist":   entry["nist"],
            "cis":    entry["cis"],
            "pci_dss": entry["pci_dss"]
        })
    return jsonify({
        "success":    True,
        "frameworks": ["NIST SP 800-63B", "CIS Benchmark (Windows)", "PCI DSS v4.0"],
        "policies":   policies
    })


@app.route("/api/compliance/assess-ad-policy", methods=["POST"])
def api_assess_ad_policy():
    """Assess a Windows / Active Directory password policy against NIST, CIS, and PCI DSS."""
    if not request.is_json:
        return jsonify({"error": "Content-Type must be application/json"}), 400
    data = request.get_json()
    if not data or not isinstance(data, dict):
        return jsonify({"error": "Malformed or missing JSON body"}), 400

    # ── Input validation ──
    required_fields = [
        "password_history", "maximum_password_age", "minimum_password_age",
        "minimum_password_length", "complexity_enabled", "reversible_encryption"
    ]
    for field in required_fields:
        if field not in data:
            return jsonify({"error": f"Missing required field: '{field}'"}), 400

    try:
        password_history       = int(data["password_history"])
        maximum_password_age   = int(data["maximum_password_age"])
        minimum_password_age   = int(data["minimum_password_age"])
        minimum_password_length = int(data["minimum_password_length"])
    except (ValueError, TypeError):
        return jsonify({"error": "password_history, maximum_password_age, minimum_password_age, "
                                 "and minimum_password_length must be integers"}), 400

    if any(v < 0 for v in [password_history, maximum_password_age,
                            minimum_password_age, minimum_password_length]):
        return jsonify({"error": "Numeric policy values must not be negative"}), 400

    # Boolean fields — accept Python bool or JSON boolean only
    complexity_enabled    = data["complexity_enabled"]
    reversible_encryption = data["reversible_encryption"]
    if not isinstance(complexity_enabled, bool):
        return jsonify({"error": "'complexity_enabled' must be a boolean (true/false)"}), 400
    if not isinstance(reversible_encryption, bool):
        return jsonify({"error": "'reversible_encryption' must be a boolean (true/false)"}), 400

    user_policy = {
        "password_history":        password_history,
        "maximum_password_age":    maximum_password_age,
        "minimum_password_age":    minimum_password_age,
        "minimum_password_length": minimum_password_length,
        "complexity_enabled":      complexity_enabled,
        "reversible_encryption":   reversible_encryption
    }

    result = _build_ad_assessment(user_policy)

    # Count gaps across all frameworks
    ad_gaps = sum(
        1 for fw_data in result["fw_results"].values()
        for detail in fw_data.values()
        if detail["alignment"] == "GAP"
    )
    avg_score = round(sum(result["fw_scores"].values()) / len(result["fw_scores"]))

    # Save to session for Dashboard and export integration (no passwords stored)
    session["latest_compliance"] = {
        "type":         "Active Directory Policy",
        "score":        avg_score,
        "gaps_count":   ad_gaps,
        "status":       "PASS" if ad_gaps == 0 else ("PARTIAL" if avg_score >= 60 else "FAIL"),
        "fw_scores":    result["fw_scores"],
        "recommendations": [r["message"] for r in result["recommendations"]],
        "timestamp":    datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "disclaimer":   result["disclaimer"]
    }

    log_event(
        "AD_POLICY_ASSESSED",
        f"AD policy assessed. NIST: {result['fw_scores']['nist']}% | "
        f"CIS: {result['fw_scores']['cis']}% | PCI: {result['fw_scores']['pci_dss']}%",
        "low"
    )
    # Include gaps_count in the API response so the frontend can read data.gaps_count directly
    result["gaps_count"] = ad_gaps
    return jsonify(result)


# ═══════════════════════════════════════════════════════════════
# TASK 3 — AWS IAM PASSWORD POLICY ASSESSMENT
# ═══════════════════════════════════════════════════════════════

def assess_aws_iam_policy_logic(user_policy: dict) -> dict:
    results = {}
    gaps_count = 0
    passed_count = 0
    recommendations = []

    # 1. Require Uppercase
    req_upper = user_policy.get("require_uppercase", False)
    if req_upper:
        align_upper = "PASS"
        passed_count += 1
    else:
        align_upper = "GAP"
        gaps_count += 1
        recommendations.append("Require uppercase characters should be Enabled to enforce password complexity.")

    # 2. Require Lowercase
    req_lower = user_policy.get("require_lowercase", False)
    if req_lower:
        align_lower = "PASS"
        passed_count += 1
    else:
        align_lower = "GAP"
        gaps_count += 1
        recommendations.append("Require lowercase characters should be Enabled to enforce password complexity.")

    # 3. Require Symbols
    req_symbols = user_policy.get("require_symbols", False)
    if req_symbols:
        align_symbols = "PASS"
        passed_count += 1
    else:
        align_symbols = "GAP"
        gaps_count += 1
        recommendations.append("Require symbols should be Enabled to enforce password complexity.")

    # 4. Require Numbers
    req_numbers = user_policy.get("require_numbers", False)
    if req_numbers:
        align_numbers = "PASS"
        passed_count += 1
    else:
        align_numbers = "GAP"
        gaps_count += 1
        recommendations.append("Require numbers should be Enabled to enforce password complexity.")

    # 5. Min Password Length
    min_len = user_policy.get("minimum_password_length", 8)
    if min_len >= 12:
        align_len = "PASS"
        passed_count += 1
    elif min_len >= 8:
        align_len = "PARTIAL"
        recommendations.append("Minimum password length meets AWS default (8) but is below best practice recommended (12).")
    else:
        align_len = "GAP"
        gaps_count += 1
        recommendations.append("Minimum password length is below the AWS default baseline of 8 characters.")

    # 6. Password Reuse Prevention
    reuse_prev = user_policy.get("password_reuse_prevention", 0)
    if reuse_prev >= 5:
        align_reuse = "PASS"
        passed_count += 1
    elif reuse_prev >= 1:
        align_reuse = "PARTIAL"
        recommendations.append("Password reuse prevention is enabled but set to less than 5 remembered passwords.")
    else:
        align_reuse = "GAP"
        gaps_count += 1
        recommendations.append("Enable password reuse prevention to prevent users from reusing at least 5 prior passwords.")

    # 7. Max Password Age
    max_age = user_policy.get("maximum_password_age", 0)
    if max_age == 0:
        align_age = "CONDITIONAL"
        passed_count += 1
        recommendations.append("Maximum password age is disabled (0) — aligned with modern guidance if MFA is strictly enforced.")
    elif 0 < max_age <= 90:
        align_age = "PASS"
        passed_count += 1
    else:
        align_age = "GAP"
        gaps_count += 1
        recommendations.append("Maximum password age exceeds the recommended 90 days rotation window.")

    total_checks = 7
    score = round((passed_count / total_checks) * 100)

    results = {
        "require_uppercase": {
            "label": "Require Uppercase Characters",
            "current_value": "Enabled" if req_upper else "Disabled",
            "expected_value": "Enabled",
            "status": align_upper,
            "explanation": "Enforces complexity by requiring uppercase letters.",
            "remediation": "Enable uppercase character requirement in IAM."
        },
        "require_lowercase": {
            "label": "Require Lowercase Characters",
            "current_value": "Enabled" if req_lower else "Disabled",
            "expected_value": "Enabled",
            "status": align_lower,
            "explanation": "Enforces complexity by requiring lowercase letters.",
            "remediation": "Enable lowercase character requirement in IAM."
        },
        "require_symbols": {
            "label": "Require Symbols",
            "current_value": "Enabled" if req_symbols else "Disabled",
            "expected_value": "Enabled",
            "status": align_symbols,
            "explanation": "Enforces complexity by requiring special characters/symbols.",
            "remediation": "Enable symbols requirement in IAM."
        },
        "require_numbers": {
            "label": "Require Numbers",
            "current_value": "Enabled" if req_numbers else "Disabled",
            "expected_value": "Enabled",
            "status": align_numbers,
            "explanation": "Enforces complexity by requiring numbers.",
            "remediation": "Enable numbers requirement in IAM."
        },
        "minimum_password_length": {
            "label": "Minimum Password Length",
            "current_value": str(min_len),
            "expected_value": "12",
            "status": align_len,
            "explanation": "Determines the minimum character length required for password validation.",
            "remediation": "Increase the minimum password length setting to 12 or higher."
        },
        "password_reuse_prevention": {
            "label": "Password Reuse Prevention",
            "current_value": str(reuse_prev) if reuse_prev > 0 else "Disabled",
            "expected_value": "5 (remembered)",
            "status": align_reuse,
            "explanation": "Prevents users from cycling through recent passwords.",
            "remediation": "Set password reuse prevention to remember at least 5 previous passwords."
        },
        "maximum_password_age": {
            "label": "Maximum Password Age",
            "current_value": str(max_age) if max_age > 0 else "Never Expires",
            "expected_value": "90 days",
            "status": align_age,
            "explanation": "Enforces rotation. Disable (0 / Never Expires) is conditional upon strict MFA enforcement.",
            "remediation": "Set maximum password age to 90 days or less, or verify that MFA is strictly required on all user accounts."
        }
    }

    if not recommendations:
        recommendations.append("All AWS IAM policy baselines are aligned with security recommendations.")

    return {
        "success": True,
        "results": results,
        "score": score,
        "gaps_count": gaps_count,
        "passed_count": passed_count,
        "status": "PASS" if gaps_count == 0 else ("PARTIAL" if score >= 60 else "FAIL"),
        "recommendations": recommendations,
        "disclaimer": "Educational Alignment / Gap Assessment — Not Official Compliance Certification."
    }


@app.route("/api/compliance/assess-aws-iam-policy", methods=["POST"])
def api_assess_aws_iam_policy():
    """Assess AWS IAM password policy settings against security baselines."""
    if not request.is_json:
        return jsonify({"error": "Content-Type must be application/json"}), 400
    data = request.get_json()
    if not data or not isinstance(data, dict):
        return jsonify({"error": "Malformed or missing JSON body"}), 400

    # Input validation
    required_fields = [
        "require_uppercase", "require_lowercase", "require_symbols", "require_numbers",
        "minimum_password_length", "password_reuse_prevention", "maximum_password_age"
    ]
    for field in required_fields:
        if field not in data:
            return jsonify({"error": f"Missing required field: '{field}'"}), 400

    try:
        minimum_password_length   = int(data["minimum_password_length"])
        password_reuse_prevention = int(data["password_reuse_prevention"])
        maximum_password_age      = int(data["maximum_password_age"])
    except (ValueError, TypeError):
        return jsonify({"error": "minimum_password_length, password_reuse_prevention, "
                                 "and maximum_password_age must be integers"}), 400

    if any(v < 0 for v in [minimum_password_length, password_reuse_prevention, maximum_password_age]):
        return jsonify({"error": "Numeric policy values must not be negative"}), 400

    require_uppercase = data["require_uppercase"]
    require_lowercase = data["require_lowercase"]
    require_symbols   = data["require_symbols"]
    require_numbers   = data["require_numbers"]

    if not all(isinstance(v, bool) for v in [require_uppercase, require_lowercase, require_symbols, require_numbers]):
        return jsonify({"error": "Complexity requirement fields must be booleans (true/false)"}), 400

    user_policy = {
        "require_uppercase":         require_uppercase,
        "require_lowercase":         require_lowercase,
        "require_symbols":           require_symbols,
        "require_numbers":           require_numbers,
        "minimum_password_length":   minimum_password_length,
        "password_reuse_prevention": password_reuse_prevention,
        "maximum_password_age":      maximum_password_age
    }

    result = assess_aws_iam_policy_logic(user_policy)

    # Save to session (Task 3 integration)
    session["latest_compliance"] = {
        "type":            "AWS IAM Policy",
        "score":           result["score"],
        "gaps_count":      result["gaps_count"],
        "status":          result["status"],
        "recommendations": result["recommendations"],
        "timestamp":       datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "disclaimer":      result["disclaimer"]
    }

    log_event(
        "AWS_IAM_POLICY_ASSESSED",
        f"AWS IAM policy assessed. Score: {result['score']}% | Gaps: {result['gaps_count']}",
        "low"
    )

    return jsonify(result)


@app.route("/api/compliance/latest", methods=["GET"])
def api_compliance_latest():
    """Retrieve the latest saved compliance assessment from session."""
    latest = session.get("latest_compliance")
    if not latest:
        return jsonify({
            "success": True,
            "has_result": False,
            "message": "No compliance assessment has been performed yet."
        })
    return jsonify({
        "success": True,
        "has_result": True,
        "result": latest
    })


@app.route("/api/compliance/export", methods=["GET"])
def api_compliance_export():
    """Export the latest compliance assessment to a plain-text file."""
    from flask import Response
    latest = session.get("latest_compliance")
    if not latest:
        return Response(
            "No compliance assessment has been performed yet in this session.",
            mimetype="text/plain",
            headers={"Content-Disposition": "attachment; filename=compliance_report.txt"}
        )


    lines = [
        "=" * 60,
        "  AUTHLAB — COMPLIANCE ASSESSMENT REPORT",
        "=" * 60,
        f"  Assessment Type: {latest.get('type', 'N/A')}",
        f"  Date/Time      : {latest.get('timestamp', 'N/A')}",
        f"  Overall Status : {latest.get('status', 'N/A')}",
    ]
    
    score = latest.get("score")
    if score is not None and score != "—":
        lines.append(f"  Overall Score  : {score}%")

    fw_scores = latest.get("fw_scores")
    if fw_scores:
        lines.append("")
        lines.append("Framework Scores:")
        lines.append("-" * 40)
        for fw_name, fw_val in fw_scores.items():
            lines.append(f"  • {fw_name.upper()}: {fw_val}%")

    lines.append("")
    lines.append("Identified Gaps:")
    lines.append("-" * 40)
    lines.append(f"  Total gaps detected: {latest.get('gaps_count', 0)}")

    lines.append("")
    lines.append("Recommendations:")
    lines.append("-" * 40)
    recs = latest.get("recommendations", [])
    if recs:
        for r in recs:
            lines.append(f"  ✔ {r}")
    else:
        lines.append("  None.")

    lines.append("")
    lines.append("Disclaimer:")
    lines.append("-" * 40)
    lines.append(f"  {latest.get('disclaimer', 'Educational alignment / gap assessment only.')}")
    lines.append("=" * 60)

    report_text = "\n".join(lines)
    from flask import Response
    return Response(
        report_text,
        mimetype="text/plain",
        headers={"Content-Disposition": "attachment; filename=compliance_report.txt"}
    )





# ═══════════════════════════════════════════════════════════════
# TASK 4 — PCI DSS v3.2.1 KNOWLEDGE CHECK
# Answers verified against PCI DSS v3.2.1 Quick Reference Guide.
# ═══════════════════════════════════════════════════════════════

PCI_DSS_KNOWLEDGE_QUESTIONS = [
    {
        "id": 1,
        "question": "Review firewall configuration rules at least every ___________.",
        "options": [
            "A. Monthly",
            "B. Every six months",
            "C. Annually",
            "D. Quarterly"
        ],
        "correct_answer": "B",
        "explanation": (
            "PCI DSS v3.2.1 Requirement 1.1.7 requires that firewall and router rule sets are "
            "reviewed at least every six months to ensure all rules remain valid and no temporary "
            "or unauthorised rules exist."
        ),
        "reference": "PCI DSS v3.2.1 Req 1.1.7"
    },
    {
        "id": 2,
        "question": "Purge unnecessarily stored data at least ___________.",
        "options": [
            "A. Annually",
            "B. Every six months",
            "C. Quarterly (every three months)",
            "D. Monthly"
        ],
        "correct_answer": "C",
        "explanation": (
            "PCI DSS v3.2.1 Requirement 3.1 mandates a data retention and disposal policy that "
            "includes a process for securely deleting stored cardholder data at least once every "
            "three months (quarterly)."
        ),
        "reference": "PCI DSS v3.2.1 Req 3.1"
    },
    {
        "id": 3,
        "question": "Install critical security patches within ___________ of release.",
        "options": [
            "A. 7 days",
            "B. 14 days",
            "C. One month (30 days)",
            "D. Three months (90 days)"
        ],
        "correct_answer": "C",
        "explanation": (
            "PCI DSS v3.2.1 Requirement 6.3.3 (formerly 6.4) requires critical security patches "
            "to be installed within one month (30 days) of release to minimise the exposure window "
            "to known vulnerabilities."
        ),
        "reference": "PCI DSS v3.2.1 Req 6.3.3"
    },
    {
        "id": 4,
        "question": (
            "Scan internal and external network vulnerabilities at least ___________ and after "
            "any significant change in the network."
        ),
        "options": [
            "A. Monthly",
            "B. Quarterly",
            "C. Every six months",
            "D. Annually"
        ],
        "correct_answer": "B",
        "explanation": (
            "PCI DSS v3.2.1 Requirement 11.2 requires both internal and external vulnerability "
            "scans to be performed at least quarterly and following any significant network change. "
            "External scans must be conducted by a PCI SSC Approved Scanning Vendor (ASV)."
        ),
        "reference": "PCI DSS v3.2.1 Req 11.2"
    },
    {
        "id": 5,
        "question": "Retain visitor logs for at least ___________ unless otherwise restricted by law.",
        "options": [
            "A. One month",
            "B. Three months",
            "C. Six months",
            "D. One year"
        ],
        "correct_answer": "B",
        "explanation": (
            "PCI DSS v3.2.1 Requirement 9.4.4 requires that visitor logs (for visitors to sensitive "
            "areas such as the cardholder data environment) are retained for at least three months, "
            "unless otherwise restricted by law."
        ),
        "reference": "PCI DSS v3.2.1 Req 9.4.4"
    },
    {
        "id": 6,
        "question": "Perform critical log reviews at least ___________.",
        "options": [
            "A. Daily",
            "B. Weekly",
            "C. Monthly",
            "D. Quarterly"
        ],
        "correct_answer": "A",
        "explanation": (
            "PCI DSS v3.2.1 Requirement 10.6.1 requires daily review of security events and logs "
            "for all critical system components, systems handling cardholder data, and security "
            "systems (firewalls, IDS/IPS)."
        ),
        "reference": "PCI DSS v3.2.1 Req 10.6.1"
    },
    {
        "id": 7,
        "question": "Retain audit trail history for at least ___________.",
        "options": [
            "A. Three months",
            "B. Six months",
            "C. One year",
            "D. Two years"
        ],
        "correct_answer": "C",
        "explanation": (
            "PCI DSS v3.2.1 Requirement 10.7 requires audit trail history to be retained for at "
            "least one year (12 months), with a minimum of three months immediately available for "
            "analysis."
        ),
        "reference": "PCI DSS v3.2.1 Req 10.7"
    },
    {
        "id": 8,
        "question": (
            "Common Vulnerability Scoring System (CVSS) base score for external scans of components "
            "in the cardholder data environment must not be equal to or higher than ___________."
        ),
        "options": [
            "A. 3.0",
            "B. 4.0",
            "C. 7.0",
            "D. 10.0"
        ],
        "correct_answer": "B",
        "explanation": (
            "PCI DSS v3.2.1 Requirement 11.2.2 (ASV scan requirements) states that a passing "
            "external scan must have no vulnerabilities with a CVSS base score of 4.0 or higher. "
            "All such vulnerabilities must be remediated before the scan is considered passing."
        ),
        "reference": "PCI DSS v3.2.1 Req 11.2.2 / ASV Program Guide"
    },
    {
        "id": 9,
        "question": (
            "Service providers using segmentation must confirm PCI DSS scope by performing "
            "penetration testing on segmentation controls at least every ___________ and after "
            "making changes to these controls."
        ),
        "options": [
            "A. Three months",
            "B. Six months",
            "C. Annually",
            "D. Every two years"
        ],
        "correct_answer": "B",
        "explanation": (
            "PCI DSS v3.2.1 Requirement 11.3.4 specifies that if network segmentation is used, "
            "service providers must verify segmentation controls are effective by conducting "
            "penetration testing at least every six months and after any changes to segmentation "
            "methods or controls."
        ),
        "reference": "PCI DSS v3.2.1 Req 11.3.4"
    },
    {
        "id": 10,
        "question": "Review security policy at least ___________.",
        "options": [
            "A. Quarterly",
            "B. Every six months",
            "C. Annually",
            "D. Every two years"
        ],
        "correct_answer": "C",
        "explanation": (
            "PCI DSS v3.2.1 Requirement 12.1.1 requires that the information security policy be "
            "reviewed at least annually and updated when the environment changes, to ensure it "
            "remains relevant and aligned with business objectives."
        ),
        "reference": "PCI DSS v3.2.1 Req 12.1.1"
    },
    {
        "id": 11,
        "question": (
            "Perform a risk assessment process at least ___________ and upon significant changes "
            "to the environment that identifies critical assets, threats, and vulnerabilities and "
            "results in a formal assessment."
        ),
        "options": [
            "A. Quarterly",
            "B. Every six months",
            "C. Annually",
            "D. Every two years"
        ],
        "correct_answer": "C",
        "explanation": (
            "PCI DSS v3.2.1 Requirement 12.2 mandates that a formal, documented risk assessment "
            "process be performed at least annually and upon significant changes to the cardholder "
            "data environment, identifying critical assets, threats, and vulnerabilities."
        ),
        "reference": "PCI DSS v3.2.1 Req 12.2"
    },
    {
        "id": 12,
        "question": (
            "Conduct reviews at least ___________ to confirm personnel is following security "
            "policies and operational procedures."
        ),
        "options": [
            "A. Monthly",
            "B. Quarterly",
            "C. Every six months",
            "D. Annually"
        ],
        "correct_answer": "B",
        "explanation": (
            "PCI DSS v3.2.1 Requirement 12.11 (applicable to service providers) requires quarterly "
            "reviews to confirm personnel are following security policies and operational procedures, "
            "including daily log reviews, firewall rule-set reviews, configuration standards "
            "application, and security alert response."
        ),
        "reference": "PCI DSS v3.2.1 Req 12.11"
    }
]

VALID_ANSWER_CHOICES = {"A", "B", "C", "D"}


@app.route("/api/learn/pci-dss-quiz", methods=["GET"])
def api_pci_dss_quiz_questions():
    """Return quiz questions and options without exposing correct answers."""
    questions_sanitised = []
    for q in PCI_DSS_KNOWLEDGE_QUESTIONS:
        questions_sanitised.append({
            "id":       q["id"],
            "question": q["question"],
            "options":  q["options"]
        })
    return jsonify({
        "success":        True,
        "total":          len(questions_sanitised),
        "questions":      questions_sanitised,
        "disclaimer":     "Educational Knowledge Check — Not Official Compliance Certification."
    })


@app.route("/api/learn/pci-dss-quiz/submit", methods=["POST"])
def api_pci_dss_quiz_submit():
    """Accept user answers, grade them, and return detailed feedback."""
    if not request.is_json:
        return jsonify({"error": "Content-Type must be application/json"}), 400
    data = request.get_json()
    if not data or not isinstance(data, dict):
        return jsonify({"error": "Malformed or missing JSON body"}), 400

    answers = data.get("answers")
    if not isinstance(answers, dict):
        return jsonify({"error": "'answers' must be a JSON object mapping question id to answer letter"}), 400

    # Build id → question lookup
    question_map = {str(q["id"]): q for q in PCI_DSS_KNOWLEDGE_QUESTIONS}

    score = 0
    total = len(PCI_DSS_KNOWLEDGE_QUESTIONS)
    results = []

    for q in PCI_DSS_KNOWLEDGE_QUESTIONS:
        qid = str(q["id"])
        user_ans = answers.get(qid)

        # Normalise — accept lowercase
        if isinstance(user_ans, str):
            user_ans = user_ans.strip().upper()
        else:
            user_ans = None

        # Validate
        if user_ans is not None and user_ans not in VALID_ANSWER_CHOICES:
            return jsonify({
                "error": f"Invalid answer value '{answers.get(qid)}' for question {q['id']}. "
                         f"Must be one of A, B, C, D."
            }), 400

        is_correct = (user_ans == q["correct_answer"])
        if is_correct:
            score += 1

        results.append({
            "id":             q["id"],
            "question":       q["question"],
            "user_answer":    user_ans,
            "correct_answer": q["correct_answer"],
            "is_correct":     is_correct,
            "explanation":    q["explanation"],
            "reference":      q["reference"]
        })

    percentage = round((score / total) * 100)

    log_event(
        "PCI_QUIZ_SUBMITTED",
        f"PCI DSS quiz submitted. Score: {score}/{total} ({percentage}%)",
        "low"
    )

    return jsonify({
        "success":    True,
        "score":      score,
        "total":      total,
        "percentage": percentage,
        "results":    results,
        "disclaimer": "Educational Knowledge Check — Not Official Compliance Certification."
    })


# ── Dashboard ──────────────────────────────────────────────────
@app.route("/api/dashboard", methods=["GET"])
def api_dashboard():
    return jsonify(get_dashboard_data())


# ── Security Event Monitoring API ──────────────────────────────
@app.route("/api/security-events", methods=["GET"])
def api_security_events():
    """
    Retrieve security audit trail events with filtering, bounded pagination,
    and high-level metric summaries.
    """
    event_type = request.args.get("type", "ALL")
    severity = request.args.get("severity", "ALL")
    outcome = request.args.get("outcome", "ALL")
    search = request.args.get("search", "")

    try:
        limit = int(request.args.get("limit", 20))
    except (ValueError, TypeError):
        limit = 20

    try:
        offset = int(request.args.get("offset", 0))
    except (ValueError, TypeError):
        offset = 0

    results = query_security_events(
        event_type=event_type,
        severity=severity,
        outcome=outcome,
        search=search,
        limit=limit,
        offset=offset,
        fallback_log=security_log
    )
    return jsonify(results)


# In-memory store for latest security assessment report
latest_security_assessment_store = {}

# ── Web Security Assessment ───────────────────────────────────
@app.route("/api/security-assessment", methods=["GET"])
def api_security_assessment():
    """Run automated inspection of application security architecture."""
    try:
        from security_assessment import run_full_security_assessment
        assessment = run_full_security_assessment(app, client=app.test_client(), is_production=IS_PRODUCTION)
        # Store in in-memory store and session summary to avoid cookie bloat
        latest_security_assessment_store["latest"] = assessment
        session["has_sec_assessment"] = True
        log_event(
            "SECURITY_ASSESSMENT_RUN",
            f"Security assessment executed: {assessment['summary']['pass']}/{assessment['summary']['total']} checks passed ({assessment['summary']['score']}%)",
            "low"
        )
        return jsonify(assessment)
    except Exception as e:
        log_event("SECURITY_ASSESSMENT_ERROR", f"Error during security assessment: {str(e)}", "high")
        return jsonify({"error": "Failed to complete security assessment."}), 500


# ── Export Report ──────────────────────────────────────────────
@app.route("/api/export-report", methods=["GET"])
def api_export_report():
    """Generate a plain-text security report."""
    dash   = get_dashboard_data()
    lines  = [
        "=" * 60,
        "  SMART AUTHENTICATION TESTING TOOL — SECURITY REPORT",
        "=" * 60,
        f"  Generated : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"  Risk Level: {dash['risk_level']}",
        f"  Total Events: {dash['total_events']}  |  High: {dash['high_events']}  |  Medium: {dash['medium_events']}",
        "",
        "VULNERABILITIES DETECTED",
        "-" * 40,
    ]
    if dash["vulnerabilities"]:
        for v in dash["vulnerabilities"]:
            lines.append(f"  • {v}")
    else:
        lines.append("  None detected in this session.")

    lines += [
        "",
        "SECURITY RECOMMENDATIONS",
        "-" * 40,
    ]
    for r in dash["recommendations"]:
        lines.append(f"  ✔ {r}")

    lines += [
        "",
        "RECENT SECURITY LOG",
        "-" * 40,
    ]
    for entry in dash["recent_log"]:
        lines.append(f"  [{entry['timestamp']}] [{entry['risk'].upper():6}] {entry['event']}: {entry['detail']}")

    # Add educational compliance baseline alignment information
    lines += [
        "",
        "EDUCATIONAL COMPLIANCE & POLICY ALIGNMENT",
        "-" * 40,
        f"  Latest Assessment: {dash['compliance']['type']}",
        f"  Overall Score    : {dash['compliance']['score']}%" + ("" if dash['compliance']['score'] == "—" else "%"),
        f"  Overall Status   : {dash['compliance']['status']}",
        f"  Unresolved Gaps  : {dash['compliance']['gaps_count']}",
        "",
        "  NOTE: Compliance assessment results are for educational gap analysis",
        "  only and do not represent official certification or legal compliance.",
    ]

    # Add Web Application Security Assessment findings if available
    sec_assess = latest_security_assessment_store.get("latest")
    if not sec_assess:
        # Fall back to live calculation if not in store
        try:
            from security_assessment import run_full_security_assessment
            sec_assess = run_full_security_assessment(app, client=app.test_client(), is_production=IS_PRODUCTION)
        except Exception:
            sec_assess = None

    if sec_assess and "summary" in sec_assess:
        s = sec_assess["summary"]
        lines += [
            "",
            "WEB APPLICATION SECURITY ASSESSMENT",
            "-" * 40,
            f"  Assessment Date: {sec_assess.get('timestamp', 'N/A')}",
            f"  Environment    : {sec_assess.get('environment', 'N/A').upper()}",
            f"  Overall Score  : {s.get('score', 0)}%",
            f"  Total Checks   : {s.get('total', 0)}  (PASS: {s.get('pass', 0)}, FAIL: {s.get('fail', 0)}, WARNING: {s.get('warning', 0)})",
            "",
            "  DETAILED ASSESSMENT FINDINGS:",
        ]
        for f in sec_assess.get("findings", []):
            lines.append(f"  [{f['status']:7}] {f['id']} - {f['title']} ({f['category']})")
            lines.append(f"            Severity: {f['severity']} | Method: {f['verification_method']}")
            lines.append(f"            Evidence: {f['evidence']}")
            lines.append(f"            Guidance: {f['recommendation']}")
            lines.append("")

    lines.append("=" * 60)
    report_text = "\n".join(lines)

    log_event(
        "REPORT_EXPORTED",
        "Plain-text security report exported",
        risk="low",
        outcome="SUCCESS",
        module="CORE"
    )

    from flask import Response
    return Response(
        report_text,
        mimetype="text/plain",
        headers={"Content-Disposition": "attachment; filename=security_report.txt"},
    )


# ═══════════════════════════════════════════════════════════════
# ENTRY POINT
# ═══════════════════════════════════════════════════════════════

if __name__ == "__main__":
    print("\n" + "=" * 55)
    print("  Smart Authentication Testing Tool")
    print("  Academic Project — Flask Server")
    print("=" * 55)
    print("  Open your browser at:  http://127.0.0.1:5000")
    if IS_PRODUCTION:
        print("  Mode: PRODUCTION (debug=False, secure cookies=True)")
    else:
        print("  Mode: DEVELOPMENT (debug=True, secure cookies=False)")
    print("=" * 55 + "\n")
    # debug=False in production prevents Flask from exposing tracebacks to clients.
    # Set FLASK_ENV=production in your deployment environment to enable production mode.
    app.run(debug=not IS_PRODUCTION, port=5000)
