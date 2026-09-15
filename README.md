# AUTHLAB — Smart Authentication Testing Tool
## Academic Project for Analyzing and Testing Authentication Mechanisms
Flask Backend + HTML/CSS/JavaScript Frontend Single-Page Application (SPA)

---

## Project Overview

AUTHLAB is an educational application designed to demonstrate and assess security practices surrounding web authentication. It integrates password analysis, attack simulation, multi-factor authentication (MFA), compliance checks, and a live security logging dashboard.

---

## Folder Structure

```
smart_auth_tool/
├── app.py                  ← Flask backend (controllers, routes & compliance engine)
├── test_app.py             ← Pytest suite (138 unit, integration, and security checks)
├── requirements.txt        ← Python dependencies (Flask & pytest)
├── wordlist.txt            ← Common passwords dictionary
├── .env.example            ← Configuration templates
├── .gitignore              ← Excludes venv, pycache, .env, and local IDE configs
├── templates/
│   └── index.html          ← Main HTML structure
└── static/
    ├── css/
    │   └── style.css       ← Custom styles (Terminal-meets-professional theme)
    └── js/
        └── main.js         ← Frontend logic, API callbacks, and DOM rendering
```

---

## Setup & Running Locally

### 1. Prerequisites
Ensure Python (3.8+) is installed. Make sure it is added to your path.

Verify:
```bash
python --version
```

### 2. Virtual Environment Setup
Navigate to the root directory and create a Python virtual environment:
```bash
# Create venv
python -m venv venv

# Activate venv (Windows PowerShell)
.\venv\Scripts\Activate.ps1

# Activate venv (Mac/Linux)
source venv/bin/activate
```

### 3. Install Dependencies
```bash
pip install -r requirements.txt
```

### 4. Configuration (.env)
Copy `.env.example` to `.env`:
```bash
copy .env.example .env
```
Fill out the values in `.env`:
*   `SECRET_KEY`: A cryptographically secure random string.
*   `FLASK_ENV`: Set to `development` for local testing, or `production` to enable secure cookies and HSTS.
*   `SMTP_HOST`/`SMTP_PORT`/`SMTP_USERNAME`/`SMTP_PASSWORD`: SMTP credentials to send actual OTP verification emails.
*   `MFA_OTP_RECIPIENT`: The email that will receive the OTP during MFA testing.

### 5. Running the Application
```bash
python app.py
```
Open your browser at: **http://127.0.0.1:5000**

---

## Running the Automated Test Suite

A complete test suite covering all modules, security configurations, headers, and rate limiting is provided in `test_app.py`. All SMTP operations are mocked during testing to support offline runs.

Run the tests using `pytest` inside the virtual environment:
```bash
python -m pytest test_app.py -v
```

---

## Demo Accounts

The application uses an in-memory database of demo users. All credentials are stored securely using `scrypt` hashing:

| Username | Password       | Simulation search space | Notes |
|---|---|---|---|
| **alice** | `Alice@2024!` | Outside search space | Strong, complex password. |
| **bob** | `password` | Inside brute-force | Weak, easily guessed password. |
| **charlie** | `123456` | Inside dictionary | Extremely weak common password. |
| **dave** | `Dave$ecure99` | Outside search space | Strong password. |

---

## Core Modules & Features

### 1. Password Security Analyzer
*   Evaluates password length, character variations (uppercase, lowercase, numbers, symbols), and common patterns.
*   Determines strength rating (Weak, Medium, Strong) and computes an overall score out of 100.
*   Provides dynamic, actionable improvement tips.

### 2. Authentication Attack Simulator
*   **Brute-Force Simulation**: Generates random candidate strings and checks them against the target account.
*   **Dictionary Attack Simulation**: Tests candidate passwords sequentially using `wordlist.txt`.
*   **Account Lockout Policy**: Simulates standard lockout controls by disabling accounts after 3 consecutive failures. Accounts can be unlocked using the "Reset Accounts" button.

### 3. Secure Multi-Factor Authentication (MFA)
*   **Two-step flow**: Password verification followed by a time-limited One-Time Password (OTP).
*   **Email Delivery**: OTPs are sent to the configured `MFA_OTP_RECIPIENT` using smtplib.
*   **Hashing & Storage**: Plaintext OTP values are never stored on the server or returned in API responses. They are hashed using SHA-256 and compared.
*   **Policies**: Evaluates expiration (120s timer), limits failed attempts (max 3 tries), and enforces replay prevention (OTP is invalidated immediately on use).

### 4. Educational UI
*   Information cards detailing password auth, token auth, biometric auth, and MFA pros/cons.
*   Educational table summarizing common authentication attacks (Phishing, Stuffing, OTP Bypass) and corresponding defenses.

### 5. Compliance & Policy Assessment
*   **Password Compliance check**: Evaluates password strings against educational baseline rules derived from NIST SP 800-63B, CIS Benchmarks, PCI DSS v4.0, Windows Active Directory defaults, and AWS IAM defaults.
*   **Custom Policy Builder**: Users can construct custom policy configurations (minimum length, complexity rules, password rotation limits, lockout levels) and assess overall alignment.
*   *Disclaimer: Results are explicitly labeled as Educational Alignment assessments and do not guarantee legal/technical compliance certification.*

### 6. Security Dashboard
*   Aggregates live metrics including current risk levels, log volume, and detected vulnerabilities.
*   Displays a real-time log of security events (failed logins, account lockouts, rate limit blocks).
*   **Report Export**: Generates and downloads a clean text-based report (`security_report.txt`) summarizing current status, logs, and compliance assessments.

---

## Security Hardening Features (Phase 1B)

*   **Cookie Security**: `SESSION_COOKIE_HTTPONLY` is set to `True` (blocks XSS script reads) and `SESSION_COOKIE_SAMESITE` is set to `"Lax"` (blocks CSRF).
*   **Environment-Aware Configuration**:
    *   `SESSION_COOKIE_SECURE`: Automatically enabled only when `FLASK_ENV=production` (requires HTTPS).
    *   `Strict-Transport-Security` (HSTS): Enabled in production to enforce HTTPS without breaking local HTTP runs.
    *   Flask `debug` mode is disabled in production to prevent leaking raw tracebacks.
*   **HTTP Security Headers**: Injected into all responses (endpoints and pages):
    *   `X-Content-Type-Options: nosniff` (MIME-sniffing protection)
    *   `X-Frame-Options: DENY` (iframe clickjacking protection)
    *   `Referrer-Policy: strict-origin-when-cross-origin` (controls referrer leaks)
    *   `Permissions-Policy`: Disables access to sensitive browser APIs (camera, microphone, geolocation).
    *   `Content-Security-Policy`: Restricts resource loads to trusted origins:
        *   `style-src`/`font-src` allows Google Fonts (`fonts.googleapis.com`, `fonts.gstatic.com`).
        *   `script-src` allows Chart.js CDN (`cdnjs.cloudflare.com`).
        *   `connect-src` allows `'self'` only (prevents data exfiltration).
*   **Global Exception Filter**: Prevents unhandled server exceptions from exposing Python traceback details in JSON responses. Standard HTTP errors (400, 401, 403, 404, 429) pass through properly.
*   **Credential Protection**: The application prevents plaintext passwords, OTP values, OTP hashes, or SMTP credentials from being logged or returned in any API responses.
*   **Rate Limiting**: sliding-window IP rate limiting is applied to all authentication-related endpoints to prevent brute force automation.

---

## Assignment Tasks Coverage

The AUTHLAB compliance and training modules directly map to the four required project deliverables:

1.  **Task 1: Framework Comparison (NIST SP 800-63B vs. PCI DSS v4.0 vs. CIS Controls v8)**
    *   *Implementation*: A matrix table comparison covering 8 core policy rules (minimum length, history, complexity, expiration, minimum age, session timeout, account disabling, lockout threshold) with context-based notes and source references. Includes an interactive matrix comparison simulator to check current custom settings.
2.  **Task 2: Active Directory Password Policy Assessment**
    *   *Implementation*: An assessment evaluator analyzing local/AD password policies (6 fields, including reversible encryption risk checks) with aligned framework scoring, specific gap counts, and detailed remediation advice.
3.  **Task 3: AWS IAM Account Password Policy Assessment**
    *   *Implementation*: Evaluates configuration against AWS IAM security baselines, checking length, character class requirements (upper/lower/symbol/number), reuse history prevention, and expiration age limits.
4.  **Task 4: PCI DSS v3.2.1 Knowledge Check Quiz**
    *   *Implementation*: A 12-question interactive security knowledge check located exclusively in the **Learn** tab, complete with immediate score grading, interactive explanations, and official reference standards.

---

## Deploying AUTHLAB on Render

### Service Configuration

| Setting | Value |
|---|---|
| **Service Type** | Web Service |
| **Runtime** | Python 3 |
| **Build Command** | `pip install -r requirements.txt` |
| **Start Command** | `gunicorn app:app` |

### Required Environment Variables

Set the following environment variables in the Render dashboard. **Never commit real values to the repository.**

| Variable | Purpose | Example / Notes |
|---|---|---|
| `SECRET_KEY` | Flask session secret | Generate with: `python -c "import secrets; print(secrets.token_hex(24))"` |
| `FLASK_ENV` | Environment mode | Set to `production` for Render |
| `SMTP_HOST` | SMTP server | `smtp.gmail.com` |
| `SMTP_PORT` | SMTP port | `587` |
| `SMTP_USERNAME` | SMTP login email | Your Gmail address |
| `SMTP_PASSWORD` | SMTP app password | [Gmail App Password](https://myaccount.google.com/apppasswords) — never your main password |
| `SMTP_FROM` | Sender address | Same as `SMTP_USERNAME` if omitted |
| `MFA_OTP_RECIPIENT` | OTP recipient email | Email address that receives the demo OTP |

### Important Deployment Notes

*   The `.env` file is for **local development only** and must **never be committed** to Git.
*   The application uses **in-memory demonstration state** — demo accounts, security logs, rate-limit counters, and session data are not persisted across server restarts. This is intentional for an academic project.
*   Gmail SMTP requires a [Google App Password](https://myaccount.google.com/apppasswords), not your regular Gmail password. Enable 2-Step Verification on your Google account first.
*   The production server uses **Gunicorn** (not Flask's built-in development server). Local development still uses `python app.py`.

---

## Academic Disclaimer

This project is an academic and educational demonstration. It is not an official compliance assessment, security certification, or production security tool.
