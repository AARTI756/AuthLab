# AUTHLAB — Smart Authentication Testing Tool
## Academic Project for Analyzing and Testing Authentication Mechanisms
Flask Backend + HTML/CSS/JavaScript Frontend Single-Page Application (SPA)

---

## Background & Academic Problem Statement: El Banco Bank (PBL 1)

In the **Web Application Security** subject, the **PBL 1 (Project-Based Learning 1)** problem statement provided by our sir focuses on **"El Banco Bank"**, a simulated financial institution facing urgent authentication vulnerabilities:

1. **Susceptibility to Credential Attacks**: The bank's customer and staff accounts were vulnerable to online dictionary attacks, automated brute-forcing, and credential stuffing due to weak password choices and absent rate limiting.
2. **Missing Account Lockout Safeguards**: Attackers could submit unbounded password guesses without triggering account suspension or lockout thresholds.
3. **Single-Factor Authentication Weakness**: Critical banking transactions and logins relied solely on single-factor passwords without secondary multi-factor verification (MFA).
4. **Lack of Compliance & Policy Baselines**: The institution lacked an automated mechanism to benchmark internal authentication configurations against industry and financial regulatory standards (PCI DSS v4.0, NIST SP 800-63B, CIS Controls v8, Windows Active Directory, and AWS IAM policies).
5. **Absence of Centralized Audit Trails & Posture Monitoring**: Security administrators had no real-time audit log, tamper-resistant security event trail, or non-destructive posture evaluation to detect and respond to attacks.

**AUTHLAB** was engineered directly to address the El Banco Bank problem statement. It delivers an interactive, safe laboratory to analyze password entropy, simulate controlled attacks against vulnerable accounts, enforce multi-factor authentication with time-limited OTPs, benchmark enterprise password policies, conduct automated architectural assessments, and maintain a structured, persistent security audit trail.

---

## System Architecture

```
smart_auth_tool/
├── app.py                      ← Flask backend (WSGI entry point app:app, routes & rate limiters)
├── security_assessment.py      ← Web Security Assessment engine (19 automated checks)
├── security_events.py          ← Security Event Monitoring & Audit Trail (SQLite + in-memory fallback)
├── test_app.py                 ← Core test suite (146 unit, integration, CSRF & proxy security checks)
├── test_security_assessment.py ← Security assessment test suite (10 checks)
├── test_security_events.py     ← Audit trail test suite (14 checks)
├── requirements.txt            ← Runtime & test dependencies (Flask, gunicorn, pytest)
├── wordlist.txt                ← Common passwords dictionary
├── .env.example                ← Environment configuration template
├── .gitignore                  ← Excludes venv, pycache, .env, *.db, *.sqlite, and local caches
├── templates/
│   └── index.html              ← Single-page application template (cybersecurity dark theme)
└── static/
    ├── css/
    │   └── style.css           ← Responsive styles (mobile, tablet, desktop)
    └── js/
        └── main.js             ← Frontend controllers, API fetch wrapper, and DOM rendering
```

---

## Setup & Running Locally (Windows & Cross-Platform)

### 1. Prerequisites
Ensure Python (3.8+) is installed and available in your environment path. Verify with:
```powershell
python --version
```

### 2. Virtual Environment Setup
Navigate to the project root directory and create a virtual environment:
```powershell
# Create venv
python -m venv venv

# Activate venv on Windows (PowerShell)
.\venv\Scripts\Activate.ps1

# (Alternative on Windows Command Prompt)
.\venv\Scripts\activate.bat

# (Alternative on macOS/Linux)
source venv/bin/activate
```

### 3. Install Dependencies
```powershell
pip install -r requirements.txt
```

### 4. Safe Secret Configuration (.env)
Create a `.env` file based on `.env.example`:
```powershell
copy .env.example .env
```
Configure your environment parameters:
* `SECRET_KEY`: A high-entropy cryptographic key (generate using `python -c "import secrets; print(secrets.token_hex(32))"`).
* `FLASK_ENV`: Set to `development` for local HTTP testing, or `production` to activate strict HSTS and `Secure` cookie attributes.
* `TRUST_PROXY`: Set to `true` (default in production) to evaluate `X-Forwarded-For` from trusted upstream peers.
* `TRUSTED_PROXIES`: Comma-separated list of trusted upstream IP addresses or CIDR networks (defaults to `127.0.0.1,::1,localhost`).
* `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD`: SMTP server credentials for actual OTP email delivery.
* `MFA_OTP_RECIPIENT`: Destination email address for MFA OTP testing.

> [!NOTE]
> Plaintext secrets and database files must never be committed to source control. `.gitignore` explicitly prevents `.env`, `*.db`, `*.sqlite`, and test artifacts from being tracked.

### 5. Running the Application
For local development:
```powershell
python app.py
```
Open your browser at: **http://127.0.0.1:5000**

For production WSGI execution (as configured on Render):
```powershell
gunicorn app:app
```

---

## Automated Test Verification

A comprehensive automated test suite covers all application routes, attack simulations, compliance logic, security headers, reverse-proxy IP handling, CSRF protections, and database fallbacks:

- `test_app.py` (146 core application, integration, and security checks)
- `test_security_assessment.py` (10 automated security architecture checks)
- `test_security_events.py` (14 structured audit trail & persistence checks)

Run the full suite:
```powershell
python -m pytest -v --tb=short
```

---

## Demo Accounts (Controlled Search Space)

All demonstration credentials are stored in-memory using `scrypt` hashing with unique salts:

| Username | Demo Password | In Attack Search Space? | Purpose in El Banco Simulation |
|---|---|---|---|
| **alice** | `Alice@2024!` | No | Strong account; primary subject for MFA walkthrough. |
| **bob** | `password` | Yes (Brute-Force) | Weak password demonstrating fast automated cracking. |
| **charlie** | `123456` | Yes (Dictionary) | Extremely common password demonstrating dictionary attack. |
| **dave** | `Dave$ecure99` | No | Strong baseline account. |

---

## Core Application Modules

### 1. Password Security Analyzer
- Evaluates length, character variety (uppercase, lowercase, digits, symbols), and common password dictionary matches.
- Produces a weighted score (0–100) and actionable security recommendations.
- Enforces an upper limit of 1024 characters to prevent Regex Denial of Service (ReDoS) and CPU exhaustion attacks.

### 2. Authentication Attack Simulator
- **Brute-Force Attack**: Generates random candidate strings and evaluates them against the selected demo account.
- **Dictionary Attack**: Tests candidate passwords sequentially against `wordlist.txt`.
- **Account Lockout Policy**: Automatically locks out an account after 3 consecutive failed attempts (HTTP 403 response). Accounts can be administratively restored via the "Reset Accounts" button.
- **Strict Boundary**: Attacks are constrained exclusively to predefined internal demo accounts. No external scanning or arbitrary target testing is permitted.

### 3. Multi-Factor Authentication (MFA)
- **Two-Step Verification**: Initial credential verification followed by a 6-digit One-Time Password (OTP).
- **Safe State Handling**: Plaintext OTP values are never stored or logged. They are hashed using SHA-256 for comparison.
- **Replay & Expiry Controls**: OTPs expire after 120 seconds, permit a maximum of 3 entry attempts, and are immediately wiped upon single use to prevent replay attacks.

### 4. Educational UI & PCI DSS Quiz
- Instructional overview of passwords, session tokens, biometrics, and multi-factor models.
- Attack table categorizing credential stuffing, brute force, and phishing with mitigations.
- **PCI DSS v3.2.1 Knowledge Check**: A 12-question quiz located in the **Learn** tab providing real-time scoring, standard citations, and explanations.

### 5. Compliance & Policy Assessment Engine
- **Framework Matrix**: 8-rule comparison matrix comparing NIST SP 800-63B, PCI DSS v4.0, and CIS Controls v8.
- **Interactive Matrix Simulator**: Enables custom policy definition and identifies framework compliance gaps.
- **Active Directory Assessment**: Analyzes 6 core Windows AD password policies (including reversible encryption hazard detection).
- **AWS IAM Assessment**: Assesses 7 AWS IAM account policy settings for enterprise compliance.

### 6. Web Application Security Assessment Module
- 19 automated, safe checks evaluating the application's own runtime configuration:
  - **HTTP Headers**: CSP, HSTS, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy.
  - **Session Cookies**: HttpOnly, SameSite, Secure flag in production, Secret Key entropy.
  - **Error Handling**: Debug status, custom exception filtering, safe 404/405 routing.
  - **Authentication Protections**: IP rate limiting, account lockout thresholds, scrypt hashing, OTP lifecycles.
  - **Input Validation**: Non-JSON rejection, missing field validation, credential non-leakage.

### 7. Security Event Monitoring & Audit Trail
- **Standardized Schema**: Captures `id`, `timestamp`, `event_type`, `severity` (INFO, LOW, MEDIUM, HIGH, CRITICAL), `outcome` (SUCCESS, FAILURE, BLOCKED, TRIGGERED, EXPIRED), `module`, and sanitized `detail`.
- **Dual Persistence Architecture**: Stores records in SQLite (`security_events.db`) with an automatic, seamless fallback to an in-memory buffer (`security_log`) if file I/O is restricted.
- **Log Injection Defense**: Strips newlines (`\r`, `\n`) and non-printable control characters from all recorded details.
- **Zero-Credential Guarantee**: Strictly excludes raw passwords, OTPs, session keys, and SMTP credentials from logs and exported reports.

---

## Reverse-Proxy Security & Cloud Readiness

### Trusted Reverse-Proxy IP Handling
When deployed behind reverse proxies (such as Render, Cloudflare, or Nginx), client IP addresses are forwarded in the `X-Forwarded-For` header. AUTHLAB enforces a strict trusted-proxy policy:
1. `is_trusted_proxy(peer)` verifies that the immediate connection peer (`request.remote_addr`) is an authorized proxy (loopback, private network, or explicitly defined in `TRUSTED_PROXIES`).
2. Client candidates in `X-Forwarded-For` are validated for correct IPv4/IPv6 syntax using Python's `ipaddress` module.
3. If the connection peer is untrusted, all client-supplied `X-Forwarded-For` headers are discarded, preventing spoofed IP addresses and rate-limit evasion.

### Render Free-Tier Ephemeral Storage Notice
On Render Free Web Services, the application container filesystem is **ephemeral**. The local SQLite database (`security_events.db`) resets whenever the container restarts or a new deployment is triggered.
- AUTHLAB handles this gracefully by initializing tables on startup and failing over to the in-memory buffer if required.
- The Dashboard Audit Trail displays a real-time status pill indicating whether records are served from `SQLite (Persistent)` or `In-Memory (Fallback)`.

---

## Step-by-Step Examiner Demonstration Sequence

1. **Launch the Application**: Run `python app.py` and navigate to `http://127.0.0.1:5000`. Point out the dark cybersecurity UI and session CSRF token.
2. **Password Analyzer**: Enter a weak password (`password`) to demonstrate immediate feedback on dictionary vulnerabilities; test a complex passphrase to show entropy calculations.
3. **Attack Simulator (El Banco Vulnerability Demo)**:
   - Select user `bob` and initiate a dictionary simulation to show fast credential discovery.
   - Observe the **Account Lockout** triggering after 3 consecutive failures.
   - Demonstrate the "Reset Accounts" function to unlock the account.
4. **MFA Module**:
   - Log in as `alice` (`Alice@2024!`).
   - Observe the 120-second countdown timer and attempt counter.
   - Enter an incorrect OTP to show failure handling and retry limits.
5. **Compliance & Policy Engine**:
   - Review the 8-rule Framework Matrix (NIST vs. PCI DSS vs. CIS).
   - Run the Active Directory Assessment to highlight the critical danger of Reversible Encryption.
   - Run the AWS IAM Assessment to evaluate cloud credential policies.
6. **Learn Tab & PCI DSS Quiz**:
   - Complete the 12-question quiz to demonstrate interactive scoring and standard references.
7. **Web Security Assessment**:
   - Click "Run Security Assessment" to display results across 19 live checks.
   - Demonstrate category and status filtering.
8. **Dashboard & Audit Trail**:
   - Review live vulnerability counts and the filtered audit log.
   - Click "Export Report" to generate and download `security_report.txt`.

---

## Academic Disclaimer

This project was developed for educational and demonstration purposes as part of the Web Application Security curriculum. It is not an official compliance certification or commercial banking platform.
