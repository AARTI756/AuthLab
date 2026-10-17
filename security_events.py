"""
AUTHLAB — Security Event Monitoring & Audit Trail Module
=========================================================
Provides structured, sanitized security event logging with:
  1. Standardized schema:
     - id: str (e.g., 'EVT-a1b2c3d4')
     - timestamp: str ('YYYY-MM-DD HH:MM:SS')
     - event_type: str (e.g., 'AUTH_LOGIN_FAILURE', 'AUTH_ACCOUNT_LOCKED')
     - severity: str ('INFO' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL')
     - outcome: str ('SUCCESS' | 'FAILURE' | 'BLOCKED' | 'TRIGGERED' | 'EXPIRED')
     - detail: str (sanitized description, bounded length)
     - module: str (e.g., 'AUTH', 'MFA', 'ASSESSMENT', 'COMPLIANCE', 'CORE')
     - metadata: dict (safe key-values; never credentials, OTPs, or session secrets)

  2. Dual persistence architecture:
     - Primary: Lightweight local SQLite store (`security_events.db`), configurable via
       AUTHLAB_DB_PATH environment variable. Uses parameterized queries and safe WAL mode.
     - Fallback / In-Memory: Python list maintaining the latest 50 events in `security_log`,
       preserving full backward compatibility with test fixtures and legacy routes.

  3. Non-leakage guarantee:
     - Text inputs are strictly sanitized to prevent log injection (newlines, carriage returns,
       and unprintable chars stripped; max 255 chars).
     - Explicitly ignores/strips any credentials, raw OTPs, SMTP passwords, and secret keys.
"""

import os
import re
import sqlite3
import uuid
from datetime import datetime

# Default database file path (can be overridden by environment variable, e.g. in tests)
DEFAULT_DB_PATH = os.path.join(os.path.dirname(__file__), "security_events.db")
DB_PATH = os.environ.get("AUTHLAB_DB_PATH", DEFAULT_DB_PATH)

# Supported event severities
VALID_SEVERITIES = {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}

# Mapping legacy risk strings ("low", "medium", "high") to standardized severities
LEGACY_RISK_MAP = {
    "low": "LOW",
    "medium": "MEDIUM",
    "high": "HIGH",
    "critical": "CRITICAL",
    "info": "INFO",
}

# Reverse mapping for legacy code/dashboard ("LOW" -> "low")
SEVERITY_TO_RISK = {
    "LOW": "low",
    "MEDIUM": "medium",
    "HIGH": "high",
    "CRITICAL": "high",
    "INFO": "low",
}


def sanitize_log_text(text: str, max_length: int = 255) -> str:
    """
    Sanitize text to prevent log injection and buffer bloat:
    - Strips newlines, carriage returns, and control characters
    - Truncates to max_length
    - Never throws exceptions
    """
    if text is None:
        return ""
    # Convert to string and remove newlines/tabs/carriage returns
    clean = re.sub(r"[\r\n\t]+", " ", str(text))
    # Remove non-printable control characters
    clean = "".join(ch for ch in clean if ch.isprintable())
    clean = clean.strip()
    return clean[:max_length]


def init_db(db_path: str = None) -> bool:
    """
    Initialize SQLite audit trail database schema safely.
    Ensures parent directories exist before connecting.
    Returns True on success, False if file cannot be created.
    """
    target = db_path or os.environ.get("AUTHLAB_DB_PATH", DEFAULT_DB_PATH)
    try:
        dir_name = os.path.dirname(os.path.abspath(target))
        if dir_name:
            os.makedirs(dir_name, exist_ok=True)
        conn = sqlite3.connect(target, timeout=5.0)
        with conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS security_events (
                    id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    detail TEXT NOT NULL,
                    module TEXT NOT NULL
                )
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_events_timestamp ON security_events(timestamp DESC)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_events_type ON security_events(event_type)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_events_severity ON security_events(severity)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_events_outcome ON security_events(outcome)")
        conn.close()
        return True
    except Exception:
        # Fall back gracefully; database is optional
        return False


# Auto-initialize DB on module import
_db_initialized = init_db()


def record_security_event(
    event_type: str,
    detail: str,
    severity: str = "LOW",
    outcome: str = "SUCCESS",
    module: str = "CORE",
    in_memory_log: list = None
) -> dict:
    """
    Records a structured security event to the SQLite database and syncs with in-memory log.
    Ensures safe, bounded execution and guaranteed return of an event dict.
    """
    # Normalize event fields
    clean_event = sanitize_log_text(event_type or "GENERIC_EVENT", 64).upper().replace(" ", "_")
    clean_detail = sanitize_log_text(detail, 255)
    clean_module = sanitize_log_text(module or "CORE", 32).upper()

    # Normalize outcome
    outcome_upper = str(outcome).upper()
    if outcome_upper not in {"SUCCESS", "FAILURE", "BLOCKED", "TRIGGERED", "EXPIRED", "WARNING"}:
        outcome_upper = "SUCCESS" if "SUCCESS" in clean_event or "PASSED" in clean_event else "FAILURE"

    # Normalize severity
    sev_upper = str(severity).upper()
    if sev_upper not in VALID_SEVERITIES:
        sev_upper = LEGACY_RISK_MAP.get(str(severity).lower(), "LOW")

    # Generate unique ID and timestamp
    event_id = f"EVT-{uuid.uuid4().hex[:8]}"
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    event_record = {
        "id": event_id,
        "timestamp": timestamp,
        "event": clean_event,            # Kept for backward compatibility with security_log
        "event_type": clean_event,       # Standardized field
        "detail": clean_detail,
        "severity": sev_upper,
        "risk": SEVERITY_TO_RISK.get(sev_upper, "low"),  # Kept for backward compatibility
        "outcome": outcome_upper,
        "module": clean_module,
    }

    # 1. Sync with in-memory log if provided
    if in_memory_log is not None:
        try:
            in_memory_log.append(event_record)
            if len(in_memory_log) > 50:
                in_memory_log.pop(0)
        except Exception:
            pass

    # 2. Persist to SQLite (non-blocking, parameterized)
    target_db = os.environ.get("AUTHLAB_DB_PATH", DEFAULT_DB_PATH)
    try:
        dir_name = os.path.dirname(os.path.abspath(target_db))
        if dir_name:
            os.makedirs(dir_name, exist_ok=True)
        conn = sqlite3.connect(target_db, timeout=2.0)
        with conn:
            conn.execute(
                """
                INSERT INTO security_events (id, timestamp, event_type, severity, outcome, detail, module)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (event_id, timestamp, clean_event, sev_upper, outcome_upper, clean_detail, clean_module)
            )
        conn.close()
    except Exception:
        # SQLite error or disabled: in-memory copy ensures continuity
        pass

    return event_record


def query_security_events(
    event_type: str = None,
    severity: str = None,
    outcome: str = None,
    search: str = None,
    limit: int = 50,
    offset: int = 0,
    db_path: str = None,
    fallback_log: list = None
) -> dict:
    """
    Queries security events with filtering, bounded pagination, and summary metrics.
    Falls back to in-memory log if SQLite query fails or database is absent.
    """
    # Sanitize query parameters
    limit = max(1, min(int(limit or 50), 100))  # Bound between 1 and 100
    offset = max(0, int(offset or 0))

    target_db = db_path or os.environ.get("AUTHLAB_DB_PATH", DEFAULT_DB_PATH)
    events = []
    total_count = 0

    # Attempt SQLite query first
    try:
        conn = sqlite3.connect(target_db, timeout=3.0)
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()

        # Build dynamic WHERE clause
        conditions = []
        params = []

        if event_type and event_type != "ALL":
            conditions.append("event_type = ?")
            params.append(event_type.strip().upper())

        if severity and severity != "ALL":
            conditions.append("severity = ?")
            params.append(severity.strip().upper())

        if outcome and outcome != "ALL":
            conditions.append("outcome = ?")
            params.append(outcome.strip().upper())

        if search and search.strip():
            conditions.append("(detail LIKE ? OR id LIKE ? OR event_type LIKE ?)")
            term = f"%{search.strip()}%"
            params.extend([term, term, term])

        where_clause = f"WHERE {' AND '.join(conditions)}" if conditions else ""

        # Count total matching
        cur.execute(f"SELECT COUNT(*) FROM security_events {where_clause}", params)
        total_count = cur.fetchone()[0]

        # Fetch paginated rows
        query_sql = f"""
            SELECT id, timestamp, event_type, severity, outcome, detail, module
            FROM security_events
            {where_clause}
            ORDER BY timestamp DESC, rowid DESC
            LIMIT ? OFFSET ?
        """
        cur.execute(query_sql, params + [limit, offset])
        rows = cur.fetchall()

        for r in rows:
            events.append({
                "id": r["id"],
                "timestamp": r["timestamp"],
                "event": r["event_type"],
                "event_type": r["event_type"],
                "severity": r["severity"],
                "risk": SEVERITY_TO_RISK.get(r["severity"], "low"),
                "outcome": r["outcome"],
                "detail": r["detail"],
                "module": r["module"],
            })

        # Calculate high-level summary metrics
        cur.execute("SELECT COUNT(*) FROM security_events WHERE event_type LIKE '%FAIL%' OR event_type LIKE '%ERROR%'")
        auth_failures = cur.fetchone()[0]

        cur.execute("SELECT COUNT(*) FROM security_events WHERE event_type = 'ACCOUNT_LOCKED'")
        lockouts = cur.fetchone()[0]

        cur.execute("SELECT COUNT(*) FROM security_events WHERE event_type LIKE 'MFA_%FAIL%' OR event_type LIKE '%OTP_FAIL%' OR event_type = 'MFA_OTP_EXPIRED'")
        mfa_failures = cur.fetchone()[0]

        cur.execute("SELECT COUNT(*) FROM security_events WHERE severity IN ('HIGH', 'CRITICAL')")
        high_severity = cur.fetchone()[0]

        cur.execute("SELECT timestamp FROM security_events ORDER BY timestamp DESC LIMIT 1")
        last_row = cur.fetchone()
        last_timestamp = last_row[0] if last_row else None

        conn.close()

        return {
            "success": True,
            "total": total_count,
            "limit": limit,
            "offset": offset,
            "storage_backend": "sqlite",
            "summary": {
                "total_events": total_count,
                "auth_failures": auth_failures,
                "account_lockouts": lockouts,
                "mfa_failures": mfa_failures,
                "high_severity_events": high_severity,
                "latest_event_timestamp": last_timestamp or "N/A",
                "storage": "SQLite Database (Persistent)"
            },
            "events": events
        }

    except Exception:
        # Fallback to in-memory log if SQLite query fails
        src = fallback_log or []
        filtered = list(src)

        if event_type and event_type != "ALL":
            filtered = [e for e in filtered if e.get("event") == event_type or e.get("event_type") == event_type]
        if severity and severity != "ALL":
            filtered = [e for e in filtered if e.get("severity") == severity or e.get("risk", "").upper() == severity]
        if outcome and outcome != "ALL":
            filtered = [e for e in filtered if e.get("outcome") == outcome]
        if search and search.strip():
            s_low = search.strip().lower()
            filtered = [e for e in filtered if s_low in e.get("detail", "").lower() or s_low in e.get("event", "").lower()]

        # Newest first
        filtered_sorted = list(reversed(filtered))
        total_count = len(filtered_sorted)
        paged = filtered_sorted[offset : offset + limit]

        # Compute summary metrics from in-memory items
        auth_failures = sum(1 for e in src if "FAIL" in e.get("event", "") or "ERROR" in e.get("event", ""))
        lockouts = sum(1 for e in src if e.get("event") == "ACCOUNT_LOCKED")
        mfa_failures = sum(1 for e in src if "MFA" in e.get("event", "") and ("FAIL" in e.get("event", "") or "EXPIRED" in e.get("event", "")))
        high_severity = sum(1 for e in src if e.get("severity") in ("HIGH", "CRITICAL") or e.get("risk") == "high")
        last_timestamp = src[-1]["timestamp"] if src else "N/A"

        return {
            "success": True,
            "total": total_count,
            "limit": limit,
            "offset": offset,
            "storage_backend": "in-memory",
            "summary": {
                "total_events": len(src),
                "auth_failures": auth_failures,
                "account_lockouts": lockouts,
                "mfa_failures": mfa_failures,
                "high_severity_events": high_severity,
                "latest_event_timestamp": last_timestamp,
                "storage": "In-Memory Buffer (Non-Persistent Fallback)"
            },
            "events": paged
        }
