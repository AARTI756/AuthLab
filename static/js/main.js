/**
 * Smart Authentication Testing Tool — Main JS
 * ============================================
 * Handles:
 *   - Tab navigation
 *   - Password analyser (Module 1)
 *   - Attack simulator (Module 2)
 *   - MFA flow (Module 3)
 *   - Dashboard refresh (Module 5)
 */

"use strict";

/* ══════════════════════════════════════════
   UTILITY HELPERS
══════════════════════════════════════════ */

/** HTML escaping to prevent XSS vulnerability */
function escapeHTML(str) {
  if (str === null || str === undefined) return "";
  return String(str).replace(/[&<>'"]/g, (tag) => {
    return {
      '&': '&amp;',
      '<': '&lt;',
      '>': '&gt;',
      "'": '&#39;',
      '"': '&quot;'
    }[tag] || tag;
  });
}

let toastTimer = null;

/** Simple API wrapper using fetch with network error safety and CSRF tokens */
async function api(path, method = "GET", body = null) {
  const csrfMeta = document.querySelector('meta[name="csrf-token"]');
  const csrfToken = csrfMeta ? csrfMeta.getAttribute('content') : "";
  const headers = {
    "Content-Type": "application/json",
    "X-Requested-With": "XMLHttpRequest",
  };
  if (csrfToken) {
    headers["X-CSRF-Token"] = csrfToken;
  }

  const opts = {
    method,
    headers,
  };
  if (body) opts.body = JSON.stringify(body);
  try {
    const res = await fetch(path, opts);
    const data = await res.json();
    return data;
  } catch (err) {
    console.warn(`[AUTHLAB API] Network or JSON parse error on ${path}:`, err);
    return { error: "Network request failed. Please check server connectivity." };
  }
}

/** Show a short toast notification */
function toast(msg, type = "info") {
  const el = document.getElementById("toast");
  if (!el) return;
  if (toastTimer) clearTimeout(toastTimer);
  el.textContent   = msg;
  el.className     = `toast ${type}`;
  el.style.display = "flex";
  toastTimer = setTimeout(() => {
    el.className = "toast hidden";
    el.style.display = "none";
  }, 3500);
}

/** Set loading state on a button */
function setLoading(btn, loading) {
  if (loading) {
    btn.dataset.originalText = btn.innerHTML;
    btn.innerHTML = '<span class="spinner"></span> Working…';
    btn.disabled  = true;
  } else {
    btn.innerHTML = btn.dataset.originalText || btn.innerHTML;
    btn.disabled  = false;
  }
}

/** Introduce an artificial delay (for realism) */
const delay = (ms) => new Promise((r) => setTimeout(r, ms));


/* ══════════════════════════════════════════
   TAB NAVIGATION
══════════════════════════════════════════ */
function switchTab(target) {
  const btn = document.querySelector(`.tab-btn[data-tab="${target}"]`);
  if (!btn) return;

  // Update buttons
  document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
  btn.classList.add("active");

  // Update panels
  document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
  const targetPanel = document.getElementById(`tab-${target}`);
  if (targetPanel) targetPanel.classList.add("active");

  // Auto-refresh dashboard when its tab is opened
  if (target === "dashboard") loadDashboard();
  if (target === "education") {
    if (typeof initializePCIQuiz === "function") {
      initializePCIQuiz();
    }
  }
  window.scrollTo({ top: 0, behavior: "smooth" });
}

document.querySelectorAll(".tab-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    switchTab(btn.dataset.tab);
  });
});

document.querySelectorAll(".dash-nav-link").forEach((btn) => {
  btn.addEventListener("click", () => {
    const target = btn.dataset.goto;
    if (target) switchTab(target);
  });
});


/* ══════════════════════════════════════════
   MODULE 1 — PASSWORD ANALYSER
══════════════════════════════════════════ */
const pwInput      = document.getElementById("pw-input");
const pwToggleBtn  = document.getElementById("pw-toggle");
const pwAnalyseBtn = document.getElementById("pw-analyse-btn");
const strengthBar  = document.getElementById("strength-bar");
const strengthLbl  = document.getElementById("strength-label");

/** Colour and width for the live strength bar (client-side heuristic) */
function updateStrengthBar(pw) {
  let score = 0;
  if (pw.length >= 8)  score += 20;
  if (pw.length >= 12) score += 10;
  if (/[A-Z]/.test(pw)) score += 20;
  if (/[a-z]/.test(pw)) score += 15;
  if (/\d/.test(pw))    score += 15;
  if (/[^a-zA-Z0-9]/.test(pw)) score += 20;
  score = Math.min(score, 100);

  const colour =
    score < 40  ? "#ef4444" :
    score < 70  ? "#f97316" : "#22c55e";

  strengthBar.style.width      = `${score}%`;
  strengthBar.style.background = colour;

  if (!pw) {
    strengthLbl.textContent = "—";
    strengthLbl.style.color = "var(--text-muted)";
  } else {
    strengthLbl.textContent = score < 40 ? "Weak" : score < 70 ? "Medium" : "Strong";
    strengthLbl.style.color = colour;
  }
}

/** Show/hide password */
pwToggleBtn.addEventListener("click", () => {
  const isHidden = pwInput.type === "password";
  pwInput.type   = isHidden ? "text" : "password";
  pwToggleBtn.textContent = isHidden ? "🙈" : "👁";
});

/** Live bar update */
pwInput.addEventListener("input", () => updateStrengthBar(pwInput.value));

/** Demo chips */
document.querySelectorAll(".chip").forEach((chip) => {
  chip.addEventListener("click", () => {
    pwInput.value = chip.dataset.pw;
    updateStrengthBar(pwInput.value);
  });
});

/** Full analysis (server-side) */
pwAnalyseBtn.addEventListener("click", async () => {
  const password = pwInput.value;
  if (!password) { toast("Please enter a password first.", "error"); return; }

  setLoading(pwAnalyseBtn, true);
  const result = await api("/api/password/analyse", "POST", { password });
  setLoading(pwAnalyseBtn, false);

  renderPasswordResults(result);
});

/** Also analyse on Enter */
pwInput.addEventListener("keyup", (e) => { if (e.key === "Enter") pwAnalyseBtn.click(); });

function renderPasswordResults(r) {
  const resultsCard = document.getElementById("pw-results");
  resultsCard.style.display = "block";

  // Strength badge colour
  const badgeEl = document.getElementById("result-strength");
  badgeEl.textContent = r.strength;
  const col  = r.strength === "Strong" ? "#22c55e" : r.strength === "Medium" ? "#f97316" : "#ef4444";
  const bg   = r.strength === "Strong" ? "rgba(34,197,94,.12)" : r.strength === "Medium" ? "rgba(249,115,22,.12)" : "rgba(239,68,68,.12)";
  badgeEl.style.color      = col;
  badgeEl.style.background = bg;
  badgeEl.style.border     = `1px solid ${col}`;

  document.getElementById("result-score").textContent = `${r.score} / 100`;

  // Build checklist
  const checks = [
    { key: "length_ok",      label: "Minimum 8 characters" },
    { key: "long_enough",    label: "12+ characters (recommended)" },
    { key: "has_uppercase",  label: "Contains uppercase letters (A-Z)" },
    { key: "has_lowercase",  label: "Contains lowercase letters (a-z)" },
    { key: "has_digit",      label: "Contains numbers (0-9)" },
    { key: "has_special",    label: "Contains special characters (!@#$…)" },
    { key: "not_common",     label: "Not a commonly used password" },
  ];
  const list = document.getElementById("checklist");
  list.innerHTML = checks.map((c) => `
    <div class="check-item ${r.checks[c.key] ? "pass" : "fail"}">
      <span class="icon">${r.checks[c.key] ? "✅" : "❌"}</span>
      <span class="label">${escapeHTML(c.label)}</span>
    </div>`).join("");

  // Suggestions
  const ul = document.getElementById("suggestions-list");
  ul.innerHTML = r.suggestions.map((s) => `<li>${escapeHTML(s)}</li>`).join("");

  toast(`Analysis complete — ${r.strength} password`, r.strength === "Strong" ? "success" : "error");
}


/* ══════════════════════════════════════════
   MODULE 2 — ATTACK SIMULATOR
══════════════════════════════════════════ */
let attackChart = null;  // Chart.js instance

/** Brute-force simulation */
document.getElementById("bf-run-btn").addEventListener("click", async () => {
  const btn      = document.getElementById("bf-run-btn");
  const username = document.getElementById("bf-user").value;
  const attempts = document.getElementById("bf-attempts").value;
  const logEl    = document.getElementById("bf-log");
  const verdictEl= document.getElementById("bf-verdict");

  setLoading(btn, true);
  logEl.style.display    = "block";
  verdictEl.style.display= "none";
  logEl.innerHTML        = '<div class="log-line info">Starting brute-force simulation…</div>';

  // Add simulated delay for effect
  await delay(600);

  const result = await api("/api/auth/brute-force", "POST", { username, attempts: parseInt(attempts) });
  setLoading(btn, false);

  if (result.error) {
    if (result.locked) {
      verdictEl.style.display = "block";
      verdictEl.className     = "verdict-box verdict-vulnerable";
      verdictEl.textContent   = result.reason || result.error;
    }
    toast(result.error, "error");
    return;
  }

  // Render log lines
  logEl.innerHTML = result.attempts.map((a) => `
    <div class="log-line ${a.matched ? "ok" : "fail"}">
      [Attempt ${String(a.attempt).padStart(2, "0")}] Tried: <strong>${escapeHTML(a.tried)}</strong> → ${escapeHTML(a.result)}
    </div>`).join("");

  if (result.locked) {
    logEl.innerHTML += `<div class="log-line info">⚠️ Account locked after ${result.total} attempts.</div>`;
  }

  // Verdict
  verdictEl.style.display = "block";
  verdictEl.className     = result.vulnerable ? "verdict-box verdict-vulnerable" : "verdict-box verdict-secure";
  verdictEl.textContent   = `${result.verdict} — ${result.reason}`;

  // Chart
  renderAttackChart(result.attempts);
  toast(`Brute-force done — ${result.verdict}`, result.vulnerable ? "error" : "success");
});

/** Dictionary attack simulation */
document.getElementById("da-run-btn").addEventListener("click", async () => {
  const btn      = document.getElementById("da-run-btn");
  const username = document.getElementById("da-user").value;
  const logEl    = document.getElementById("da-log");
  const verdictEl= document.getElementById("da-verdict");

  setLoading(btn, true);
  logEl.style.display    = "block";
  verdictEl.style.display= "none";
  logEl.innerHTML        = '<div class="log-line info">Loading wordlist and starting attack…</div>';

  await delay(800);

  const result = await api("/api/auth/dictionary", "POST", { username });
  setLoading(btn, false);

  if (result.error) {
    if (result.locked) {
      verdictEl.style.display = "block";
      verdictEl.className     = "verdict-box verdict-vulnerable";
      verdictEl.textContent   = result.verdict || result.error;
    }
    toast(result.error, "error");
    return;
  }

  logEl.innerHTML = result.attempts.map((a) => `
    <div class="log-line ${a.matched ? "ok" : "fail"}">
      [${String(a.attempt).padStart(2, "0")}] "${escapeHTML(a.tried)}" → ${escapeHTML(a.result)}
    </div>`).join("");

  logEl.innerHTML += `<div class="log-line info">Wordlist size: ${result.wordlist_size} entries checked.</div>`;

  verdictEl.style.display = "block";
  verdictEl.className     = result.found ? "verdict-box verdict-vulnerable" : "verdict-box verdict-secure";
  verdictEl.textContent   = result.verdict;

  toast(result.found ? "Password found in dictionary!" : "Password not in wordlist.", result.found ? "error" : "success");
});

/** Reset demo accounts */
document.getElementById("reset-accounts-btn").addEventListener("click", async () => {
  const btn = document.getElementById("reset-accounts-btn");
  setLoading(btn, true);
  try {
    await api("/api/auth/reset", "POST");
    toast("All demo accounts reset & unlocked.", "success");
    // If dashboard was loaded, refresh it if user visits
    const bfLog = document.getElementById("bf-log");
    const daLog = document.getElementById("da-log");
    if (bfLog) bfLog.innerHTML = '<div class="log-line info">Accounts reset to default state.</div>';
    if (daLog) daLog.innerHTML = '<div class="log-line info">Accounts reset to default state.</div>';
  } catch (err) {
    toast("Failed to reset accounts. Please try again.", "error");
  } finally {
    setLoading(btn, false);
  }
});

/** Render Chart.js bar chart for attack attempts */
function renderAttackChart(attempts) {
  const card = document.getElementById("attack-visual-card");
  card.style.display = "block";

  const ctx = document.getElementById("attack-chart").getContext("2d");
  if (attackChart) attackChart.destroy();

  const labels  = attempts.map((a) => `#${a.attempt}`);
  const matched = attempts.map((a) => (a.matched ? 1 : 0));
  const failed  = attempts.map((a) => (a.matched ? 0 : 1));

  attackChart = new Chart(ctx, {
    type: "bar",
    data: {
      labels,
      datasets: [
        { label: "Failed",  data: failed,  backgroundColor: "rgba(239,68,68,.6)",  borderRadius: 3 },
        { label: "Matched", data: matched, backgroundColor: "rgba(34,197,94,.8)",  borderRadius: 3 },
      ],
    },
    options: {
      responsive: true,
      plugins: {
        legend: { labels: { color: "#8a9bc0", font: { family: "Space Mono", size: 11 } } },
      },
      scales: {
        x: { stacked: true, ticks: { color: "#4a5a7a" }, grid: { color: "#243050" } },
        y: { stacked: true, ticks: { color: "#4a5a7a", stepSize: 1 }, grid: { color: "#243050" }, beginAtZero: true },
      },
    },
  });
}


/* ══════════════════════════════════════════
   MODULE 3 — MFA FLOW
══════════════════════════════════════════ */
let otpTimerInterval = null;  // Reference to the countdown interval

/** Step 1: Verify password */
document.getElementById("mfa-pw-btn").addEventListener("click", async () => {
  const btn      = document.getElementById("mfa-pw-btn");
  const username = document.getElementById("mfa-user").value;
  const password = document.getElementById("mfa-password").value;
  const msgEl    = document.getElementById("mfa-pw-msg");

  if (!password) { showMfaMsg("mfa-pw-msg", "Please enter a password.", "error"); return; }

  setLoading(btn, true);
  const result = await api("/api/mfa/verify-password", "POST", { username, password });
  setLoading(btn, false);

  if (!result.success) {
    showMfaMsg("mfa-pw-msg", result.message, "error");
    return;
  }

  // Show status success
  showMfaMsg("mfa-pw-msg", result.message, "success");

  // Move to step 2 after short delay
  await delay(700);
  switchMfaStep(1, 2);
  startOtpTimer(result.expires_in || 120);
});

/** Step 2: Verify OTP */
document.getElementById("mfa-otp-btn").addEventListener("click", async () => {
  const btn   = document.getElementById("mfa-otp-btn");
  const otp   = document.getElementById("otp-input").value.trim();

  if (!otp || otp.length !== 6) { showMfaMsg("mfa-otp-msg", "Enter a 6-digit OTP.", "error"); return; }

  setLoading(btn, true);
  const result = await api("/api/mfa/verify-otp", "POST", { otp });
  setLoading(btn, false);

  if (!result.success) {
    showMfaMsg("mfa-otp-msg", result.message, "error");
    return;
  }

  clearInterval(otpTimerInterval);
  document.getElementById("mfa-success-msg").textContent = result.message;
  switchMfaStep(2, 3);
});

/** Restart MFA flow */
document.getElementById("mfa-restart-btn").addEventListener("click", () => {
  clearInterval(otpTimerInterval);
  document.getElementById("mfa-password").value = "";
  document.getElementById("otp-input").value     = "";
  ["mfa-pw-msg", "mfa-otp-msg"].forEach((id) => {
    const el = document.getElementById(id);
    el.textContent = "";
    el.className   = "mfa-msg";
  });
  // Reset step indicators
  document.querySelectorAll(".step").forEach((s) => {
    s.classList.remove("active", "done");
  });
  document.getElementById("step1-indicator").classList.add("active");
  switchMfaStep(null, 1);
});

/** Show/hide MFA step panels and update step indicator */
function switchMfaStep(fromStep, toStep) {
  if (fromStep) {
    document.getElementById(`mfa-step${fromStep}`).classList.add("hidden");
    const fromInd = document.getElementById(`step${fromStep}-indicator`);
    fromInd.classList.remove("active");
    fromInd.classList.add("done");
  }
  document.getElementById(`mfa-step${toStep}`).classList.remove("hidden");
  const toInd = document.getElementById(`step${toStep}-indicator`);
  toInd.classList.remove("done");
  toInd.classList.add("active");
}

/** Display a status message in the MFA panels */
function showMfaMsg(elId, text, type) {
  const el  = document.getElementById(elId);
  el.textContent = text;
  el.className   = `mfa-msg ${type}`;
}

/** Countdown timer for OTP expiry */
function startOtpTimer(seconds) {
  const countEl = document.getElementById("timer-count");
  let remaining = seconds;
  countEl.textContent = remaining;

  clearInterval(otpTimerInterval);
  otpTimerInterval = setInterval(() => {
    remaining--;
    countEl.textContent = remaining;
    if (remaining <= 0) {
      clearInterval(otpTimerInterval);
      showMfaMsg("mfa-otp-msg", "OTP has expired. Please restart.", "error");
      document.getElementById("mfa-otp-btn").disabled = true;
    }
  }, 1000);
}


/* ══════════════════════════════════════════
   MODULE 5 — DASHBOARD
══════════════════════════════════════════ */
async function loadDashboard() {
  const data = await api("/api/dashboard");

  // Stats
  document.getElementById("dash-total").textContent  = data.total_events;
  document.getElementById("dash-high").textContent   = data.high_events;
  document.getElementById("dash-medium").textContent = data.medium_events;

  // Compliance
  const compLatest = await api("/api/compliance/latest");
  const compScoreEl = document.getElementById("dash-compliance-score");
  const compStatusEl = document.getElementById("dash-compliance-status");
  if (compLatest && compLatest.success && compLatest.has_result) {
    const res = compLatest.result;
    compScoreEl.textContent = (res.score === "—" || res.score === undefined) ? "—" : `${res.score}%`;
    compStatusEl.innerHTML = `${escapeHTML(res.status)} (${escapeHTML(res.type)})<br><span style="text-transform:none; font-size:0.7rem; color:var(--text-muted);">Gaps: ${res.gaps_count}</span>`;
    const statusColors = {
      PASS: "var(--green)",
      PARTIAL: "var(--orange)",
      FAIL: "var(--red)",
      UNASSESSED: "var(--text-muted)"
    };
    compStatusEl.style.color = statusColors[res.status] || "var(--text-secondary)";
  } else {
    compScoreEl.textContent = "—";
    compStatusEl.textContent = "No compliance assessment yet";
    compStatusEl.style.color = "var(--text-muted)";
  }

  // Risk level
  const riskEl = document.getElementById("dash-risk");
  riskEl.textContent = data.risk_level;
  riskEl.className   = `stat-value risk-${data.risk_level.toLowerCase()}`;

  // Risk card border
  const riskCard = document.getElementById("risk-card");
  const riskColors = { Low: "#22c55e", Medium: "#f97316", High: "#ef4444" };
  riskCard.style.borderColor = riskColors[data.risk_level] || "#243050";

  // Vulnerabilities
  const vulnList = document.getElementById("vuln-list");
  if (data.vulnerabilities.length === 0) {
    vulnList.innerHTML = '<li class="empty-item">No vulnerabilities detected yet. Run attack simulations to see results.</li>';
  } else {
    vulnList.innerHTML = data.vulnerabilities.map((v) => `<li>${escapeHTML(v)}</li>`).join("");
  }

  // Recommendations
  const recList = document.getElementById("rec-list");
  recList.innerHTML = data.recommendations.map((r) => `<li>${escapeHTML(r)}</li>`).join("");

  // Populate security audit events
  await loadSecurityEvents(currentAuditOffset);
}

/* ── Security Event Monitoring & Audit Trail ───────── */
let currentAuditOffset = 0;
const AUDIT_PAGE_SIZE = 20;

async function loadSecurityEvents(offset = 0) {
  currentAuditOffset = Math.max(0, offset);
  const typeFilter = document.getElementById("log-filter-type") ? document.getElementById("log-filter-type").value : "ALL";
  const sevFilter = document.getElementById("log-filter-severity") ? document.getElementById("log-filter-severity").value : "ALL";
  const outcomeFilter = document.getElementById("log-filter-outcome") ? document.getElementById("log-filter-outcome").value : "ALL";
  const searchFilter = document.getElementById("log-filter-search") ? document.getElementById("log-filter-search").value.trim() : "";

  const params = new URLSearchParams({
    type: typeFilter,
    severity: sevFilter,
    outcome: outcomeFilter,
    search: searchFilter,
    limit: AUDIT_PAGE_SIZE,
    offset: currentAuditOffset
  });

  try {
    const res = await fetch(`/api/security-events?${params.toString()}`);
    if (!res.ok) {
      const tbody = document.getElementById("log-body");
      if (tbody) tbody.innerHTML = '<tr><td colspan="6" class="empty-row" style="color:var(--red);">Failed to load security audit events. Please check connectivity or refresh.</td></tr>';
      return;
    }
    const data = await res.json();
    if (!data.success) {
      const tbody = document.getElementById("log-body");
      if (tbody) tbody.innerHTML = '<tr><td colspan="6" class="empty-row" style="color:var(--red);">Could not parse security event records.</td></tr>';
      return;
    }


    // Update summary metrics
    if (data.summary) {
      const elTotal = document.getElementById("audit-stat-total");
      const elAuthFails = document.getElementById("audit-stat-auth-fails");
      const elLockouts = document.getElementById("audit-stat-lockouts");
      const elMfaFails = document.getElementById("audit-stat-mfa-fails");
      const elHighSev = document.getElementById("audit-stat-high-sev");
      const elStorage = document.getElementById("audit-stat-storage");

      if (elTotal) elTotal.textContent = data.summary.total_events || 0;
      if (elAuthFails) elAuthFails.textContent = data.summary.auth_failures || 0;
      if (elLockouts) elLockouts.textContent = data.summary.account_lockouts || 0;
      if (elMfaFails) elMfaFails.textContent = data.summary.mfa_failures || 0;
      if (elHighSev) elHighSev.textContent = data.summary.high_severity_events || 0;
      if (elStorage) {
        elStorage.textContent = data.storage_backend === "sqlite" ? "SQLite (Persistent)" : "In-Memory (Fallback)";
        elStorage.style.color = data.storage_backend === "sqlite" ? "var(--green)" : "var(--yellow)";
      }
    }

    // Render table rows
    const tbody = document.getElementById("log-body");
    if (tbody) {
      if (!data.events || data.events.length === 0) {
        tbody.innerHTML = '<tr><td colspan="6" class="empty-row">No security events match the selected criteria.</td></tr>';
      } else {
        tbody.innerHTML = data.events.map((e) => {
          const sev = escapeHTML(e.severity || e.risk || "LOW").toUpperCase();
          const outcome = escapeHTML(e.outcome || "SUCCESS").toUpperCase();
          const module = escapeHTML(e.module || "CORE").toUpperCase();
          const id = escapeHTML(e.id || "");
          const eventType = escapeHTML(e.event_type || e.event || "UNKNOWN");
          const detail = escapeHTML(e.detail || "");
          const time = escapeHTML(e.timestamp || "");

          return `
            <tr class="risk-${escapeHTML((e.risk || 'low').toLowerCase())}">
              <td class="col-time">${time}</td>
              <td class="col-module"><span class="badge-module">${module}</span> <small style="color:var(--text-muted); font-size:0.75rem;">${id}</small></td>
              <td class="col-event"><strong>${eventType}</strong></td>
              <td class="col-outcome"><span class="outcome-tag outcome-${outcome.toLowerCase()}">${outcome}</span></td>
              <td class="col-risk"><span class="sev-badge sev-${sev.toLowerCase()}">${sev}</span></td>
              <td class="col-detail">${detail}</td>
            </tr>
          `;
        }).join("");
      }
    }

    // Update pagination controls
    const total = data.total || 0;
    const start = total === 0 ? 0 : currentAuditOffset + 1;
    const end = Math.min(currentAuditOffset + AUDIT_PAGE_SIZE, total);
    const pageInfo = document.getElementById("log-pagination-info");
    if (pageInfo) {
      pageInfo.textContent = `Showing ${start}-${end} of ${total} events`;
    }

    const prevBtn = document.getElementById("log-prev-page");
    const nextBtn = document.getElementById("log-next-page");
    if (prevBtn) prevBtn.disabled = (currentAuditOffset === 0);
    if (nextBtn) nextBtn.disabled = (currentAuditOffset + AUDIT_PAGE_SIZE >= total);

  } catch (err) {
    console.warn("Could not load security events:", err);
    const tbody = document.getElementById("log-body");
    if (tbody) tbody.innerHTML = '<tr><td colspan="6" class="empty-row" style="color:var(--red);">Network error while loading security audit trail.</td></tr>';
  }

}

// Event listeners for filters and pagination
const filterTypeEl = document.getElementById("log-filter-type");
const filterSevEl = document.getElementById("log-filter-severity");
const filterOutcomeEl = document.getElementById("log-filter-outcome");
const filterSearchEl = document.getElementById("log-filter-search");
const filterResetBtn = document.getElementById("log-filter-reset");

if (filterTypeEl) filterTypeEl.addEventListener("change", () => loadSecurityEvents(0));
if (filterSevEl) filterSevEl.addEventListener("change", () => loadSecurityEvents(0));
if (filterOutcomeEl) filterOutcomeEl.addEventListener("change", () => loadSecurityEvents(0));
if (filterSearchEl) {
  let searchTimeout;
  filterSearchEl.addEventListener("input", () => {
    clearTimeout(searchTimeout);
    searchTimeout = setTimeout(() => loadSecurityEvents(0), 300);
  });
}
if (filterResetBtn) {
  filterResetBtn.addEventListener("click", () => {
    if (filterTypeEl) filterTypeEl.value = "ALL";
    if (filterSevEl) filterSevEl.value = "ALL";
    if (filterOutcomeEl) filterOutcomeEl.value = "ALL";
    if (filterSearchEl) filterSearchEl.value = "";
    loadSecurityEvents(0);
  });
}

const prevPageBtn = document.getElementById("log-prev-page");
const nextPageBtn = document.getElementById("log-next-page");
if (prevPageBtn) {
  prevPageBtn.addEventListener("click", () => {
    if (currentAuditOffset >= AUDIT_PAGE_SIZE) {
      loadSecurityEvents(currentAuditOffset - AUDIT_PAGE_SIZE);
    }
  });
}
if (nextPageBtn) {
  nextPageBtn.addEventListener("click", () => {
    loadSecurityEvents(currentAuditOffset + AUDIT_PAGE_SIZE);
  });
}

/** Refresh button */
document.getElementById("refresh-dash-btn").addEventListener("click", async () => {
  await loadDashboard();
  toast("Dashboard and audit trail refreshed.", "success");
});


/* ══════════════════════════════════════════
   COMPLIANCE MODULE (EDUCATIONAL)
   ══════════════════════════════════════════ */

// Sub-navigation switching
const btnSubComparison = document.getElementById("btn-sub-comparison");
const btnSubAd         = document.getElementById("btn-sub-ad");
const btnSubAws        = document.getElementById("btn-sub-aws");

const panelComparison = document.getElementById("sub-panel-comparison");
const panelAd         = document.getElementById("sub-panel-ad");
const panelAws        = document.getElementById("sub-panel-aws");

const allSubBtns   = [btnSubComparison, btnSubAd, btnSubAws];
const allSubPanels = [panelComparison,  panelAd,  panelAws];

function switchSubTab(activeBtn, activePanel) {
  allSubBtns.forEach(b   => b.classList.remove("active"));
  allSubPanels.forEach(p => p.classList.add("hidden"));
  activeBtn.classList.add("active");
  activePanel.classList.remove("hidden");
}

btnSubComparison.addEventListener("click", () => switchSubTab(btnSubComparison, panelComparison));
btnSubAd.addEventListener("click",         () => switchSubTab(btnSubAd,         panelAd));
btnSubAws.addEventListener("click",        () => switchSubTab(btnSubAws,        panelAws));








// --- Task 1 Framework Comparison UI Logic ---

async function loadFrameworkComparisonTable() {
  const data = await api("/api/compliance/framework-comparison");
  if (!data || !data.success) {
    document.getElementById("framework-comparison-body").innerHTML =
      '<tr><td colspan="4" class="empty-row" style="color: var(--red)">Failed to load framework comparison data.</td></tr>';
    return;
  }

  const tbody = document.getElementById("framework-comparison-body");
  tbody.innerHTML = data.policies.map(p => {
    const cellNist = formatComparisonCell(p.nist);
    const cellPci = formatComparisonCell(p.pci_dss);
    const cellCis = formatComparisonCell(p.cis);

    return `
      <tr>
        <td style="font-weight: 500; color: var(--text-primary); font-size: 0.85rem; vertical-align: middle;">${escapeHTML(p.name)}</td>
        <td style="vertical-align: top;">${cellNist}</td>
        <td style="vertical-align: top;">${cellPci}</td>
        <td style="vertical-align: top;">${cellCis}</td>
      </tr>
    `;
  }).join("");
}

function formatComparisonCell(cellData) {
  if (!cellData) return `<span class="comp-badge fail">N/A</span>`;
  const badgeClass = getBadgeClassForStatus(cellData.status);

  let valText = cellData.value;
  if (valText === "N/A" || valText === "Disabled" || valText === "Enabled" || valText === "Conditional") {
    // raw keyword
  } else {
    // context-based suffixes
    if (cellData.notes.toLowerCase().includes("character")) {
      valText += " chars";
    } else if (cellData.notes.toLowerCase().includes("minute")) {
      valText += " mins";
    } else if (cellData.notes.toLowerCase().includes("day")) {
      valText += " days";
    } else if (cellData.notes.toLowerCase().includes("attempt")) {
      valText += " attempts";
    }
  }

  return `
    <div style="display: flex; flex-direction: column; gap: 0.25rem;">
      <div style="display: flex; align-items: center; gap: 0.5rem; justify-content: space-between;">
        <strong style="color: var(--text-primary); font-size: 0.85rem;">${escapeHTML(valText)}</strong>
        <span class="comp-badge ${badgeClass}" style="padding: 0.1rem 0.35rem; font-size: 0.65rem;">${escapeHTML(cellData.status)}</span>
      </div>
      <div style="font-size: 0.76rem; color: var(--text-secondary); line-height: 1.35; margin-top: 0.15rem;" title="${escapeHTML(cellData.source_ref)}">
        ${escapeHTML(cellData.notes)}
      </div>
    </div>
  `;
}

function getBadgeClassForStatus(status) {
  const s = status.toLowerCase();
  if (s.includes("requirement")) return "pass";
  if (s.includes("recommendation") || s.includes("guideline")) return "partial";
  if (s.includes("conditional")) return "partial";
  return "fail"; // N/A
}

// Simulator check trigger
const simAssessBtn = document.getElementById("sim-assess-btn");
simAssessBtn.addEventListener("click", async () => {
  const body = {
    min_length: parseInt(document.getElementById("sim-min-length").value, 10) || 8,
    history_count: parseInt(document.getElementById("sim-history").value, 10) || 0,
    complexity_enabled: document.getElementById("sim-complexity").checked,
    expiration_days: parseInt(document.getElementById("sim-expiration").value, 10) || 0,
    min_age_days: parseInt(document.getElementById("sim-min-age").value, 10) || 0,
    session_timeout_mins: parseInt(document.getElementById("sim-timeout").value, 10) || 0,
    inactive_disable_days: parseInt(document.getElementById("sim-inactive").value, 10) || 0,
    lockout_threshold: parseInt(document.getElementById("sim-lockout").value, 10) || 0
  };

  setLoading(simAssessBtn, true);
  const data = await api("/api/compliance/compare-policy-matrix", "POST", body);
  setLoading(simAssessBtn, false);

  if (!data || !data.success) {
    toast(data.error || "Simulation evaluation failed.", "error");
    return;
  }

  document.getElementById("sim-results-card").style.display = "block";
  const tbody = document.getElementById("sim-results-body");

  const rowLabels = {
    min_length: "Minimum password length",
    history_count: "Password history (number)",
    complexity_enabled: "Complexity",
    expiration_days: "Password expiration (days)",
    min_age_days: "Minimum password age (days)",
    session_timeout_mins: "Session idle timeout (minutes)",
    inactive_disable_days: "Disable inactive accounts (days)",
    lockout_threshold: "Account lockout threshold (attempts)"
  };

  tbody.innerHTML = Object.entries(rowLabels).map(([key, label]) => {
    const nistVal = data.results.nist[key];
    const pciVal = data.results.pci_dss[key];
    const cisVal = data.results.cis[key];

    return `
      <tr>
        <td style="font-weight: 500; color: var(--text-primary); font-size: 0.82rem; padding: 0.5rem 0.75rem;">${escapeHTML(label)}</td>
        <td style="padding: 0.5rem 0.75rem;"><span class="comp-badge ${getBadgeClassForAlign(nistVal)}">${escapeHTML(nistVal)}</span></td>
        <td style="padding: 0.5rem 0.75rem;"><span class="comp-badge ${getBadgeClassForAlign(pciVal)}">${escapeHTML(pciVal)}</span></td>
        <td style="padding: 0.5rem 0.75rem;"><span class="comp-badge ${getBadgeClassForAlign(cisVal)}">${escapeHTML(cisVal)}</span></td>
      </tr>
    `;
  }).join("");

  toast("Policy matrix comparison complete.", "success");
});

function getBadgeClassForAlign(align) {
  const a = align.toLowerCase();
  if (a === "pass") return "pass";
  if (a === "partial" || a === "conditional") return "partial";
  if (a === "gap") return "fail";
  return "na"; // N/A
}




// Prevent all form default submissions (page reloads) globally — CSP safe
document.addEventListener("submit", (e) => { e.preventDefault(); });

// Initial dashboard and comparison table load
loadDashboard();
loadFrameworkComparisonTable();


/* ══════════════════════════════════════════
   TASK 2 — ACTIVE DIRECTORY POLICY ASSESSMENT
   ══════════════════════════════════════════ */

const adAssessBtn = document.getElementById("ad-assess-btn");

adAssessBtn.addEventListener("click", async () => {
  const body = {
    password_history:        parseInt(document.getElementById("ad-history").value,    10) || 0,
    maximum_password_age:    parseInt(document.getElementById("ad-max-age").value,    10) || 0,
    minimum_password_age:    parseInt(document.getElementById("ad-min-age").value,    10) || 0,
    minimum_password_length: parseInt(document.getElementById("ad-min-length").value, 10) || 0,
    complexity_enabled:      document.getElementById("ad-complexity").value  === "true",
    reversible_encryption:   document.getElementById("ad-reversible").value  === "true"
  };

  setLoading(adAssessBtn, true);
  const data = await api("/api/compliance/assess-ad-policy", "POST", body);
  setLoading(adAssessBtn, false);

  if (!data || !data.success) {
    toast(data.error || "AD policy assessment failed.", "error");
    return;
  }

  // Show result cards
  document.getElementById("ad-results-card").style.display     = "block";
  document.getElementById("ad-remediation-card").style.display = "block";

  // Summary and Gaps calculations
  const totalGaps = data.gaps_count;
  const highPriority = data.recommendations.filter(r => r.priority === "high" || r.message.includes("🔴")).length;
  const reversibleEnabled = body.reversible_encryption;

  const alertEl = document.getElementById("ad-summary-alert");
  alertEl.style.display = "block";

  let summaryHtml = `
    <div style="font-weight: 600; font-size: 1rem; margin-bottom: 0.5rem; color: var(--text-primary);">
      📊 Assessment Summary
    </div>
    <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 1rem; margin-bottom: 0.75rem;">
      <div style="font-size: 0.85rem; color: var(--text-secondary);">
        Total Gaps Detected: <strong style="color: ${totalGaps > 0 ? "var(--red)" : "var(--green)"};">${totalGaps}</strong>
      </div>
      <div style="font-size: 0.85rem; color: var(--text-secondary);">
        High Priority Issues: <strong style="color: ${highPriority > 0 ? "var(--red)" : "var(--green)"};">${highPriority}</strong>
      </div>
    </div>
  `;

  if (reversibleEnabled) {
    summaryHtml += `
      <div style="padding: 0.75rem; border: 1px solid rgba(239, 68, 68, 0.4); background: rgba(239, 68, 68, 0.08); color: var(--red); border-radius: 6px; font-weight: 600; font-size: 0.85rem; margin-bottom: 0.75rem;">
        🚨 CRITICAL SECURITY RISK: Reversible encryption is currently ENABLED in Active Directory. This allows passwords to be decrypted into their original plaintext form, posing a severe compromise hazard. Disable this setting immediately.
      </div>
    `;
  }

  summaryHtml += `
    <div style="font-size: 0.82rem; border-top: 1px dashed var(--border); padding-top: 0.75rem; color: var(--text-secondary);">
      <strong>ℹ️ Framework Philosophy Conflicts:</strong>
      <ul style="padding-left: 1.2rem; margin-top: 0.35rem; line-height: 1.45;">
        <li><strong>NIST vs. PCI DSS/CIS:</strong> NIST SP 800-63B advises <em>against</em> character complexity constraints and periodic password expiration because they lead to predictable user substitutions. However, PCI DSS and CIS Controls still recommend complexity checks.</li>
        <li><strong>Password Expiration:</strong> NIST and CIS recommend disabling periodic expiration. PCI DSS v4.0 requires 90-day password rotation <em>only</em> if Multi-Factor Authentication (MFA) is absent.</li>
      </ul>
    </div>
  `;
  alertEl.innerHTML = summaryHtml;

  // Disclaimer
  document.getElementById("ad-disclaimer").textContent = "⚠️ " + data.disclaimer;


  // Framework score badges
  const scoreRow = document.getElementById("ad-score-row");
  const fwLabels = { nist: "NIST SP 800-63B", cis: "CIS Benchmark", pci_dss: "PCI DSS v4.0" };
  scoreRow.innerHTML = Object.entries(data.fw_scores).map(([fw, score]) => {
    const cls = score >= 80 ? "pass" : score >= 50 ? "partial" : "fail";
    return `<div style="background:var(--card-bg); border:1px solid var(--border); border-radius:8px; padding:0.75rem 1.25rem; text-align:center; min-width:140px;">
      <div style="font-size:0.78rem; color:var(--text-muted); margin-bottom:0.3rem;">${escapeHTML(fwLabels[fw])}</div>
      <div class="comp-badge ${cls}" style="font-size:1.1rem; padding:0.25rem 0.6rem;">${score}%</div>
    </div>`;
  }).join("");

  // Comparison matrix
  renderADResults(data.fw_results, body);

  // Remediation table + actions
  renderADRemediation(body, data.recommended_policy, data.recommendations);

  toast("AD policy assessment complete.", "success");
});


function renderADResults(fwResults, userPolicy) {
  const tbody = document.getElementById("ad-results-body");
  const keyLabels = {
    password_history:        "Enforce Password History",
    maximum_password_age:    "Maximum Password Age",
    minimum_password_age:    "Minimum Password Age",
    minimum_password_length: "Minimum Password Length",
    complexity_enabled:      "Password Complexity Required",
    reversible_encryption:   "Reversible Encryption"
  };

  tbody.innerHTML = Object.entries(keyLabels).map(([key, label]) => {
    const nist = fwResults.nist[key];
    const cis  = fwResults.cis[key];
    const pci  = fwResults.pci_dss[key];
    const cur  = formatADCurrentValue(key, userPolicy[key]);

    const cell = (r) => {
      const cls = getBadgeClassForAlign(r.alignment);
      return `<td style="padding:0.5rem 0.75rem; vertical-align:top;">
        <span class="comp-badge ${cls}">${escapeHTML(r.alignment)}</span>
        <div style="font-size:0.72rem; color:var(--text-secondary); margin-top:0.2rem; line-height:1.3;" title="${escapeHTML(r.source_ref)}">
          Baseline: <strong>${escapeHTML(String(r.baseline))}</strong>
          <br><em>${escapeHTML(r.status)}</em>
        </div>
      </td>`;
    };

    return `<tr>
      <td style="font-weight:500; color:var(--text-primary); font-size:0.83rem; padding:0.5rem 0.75rem; vertical-align:middle;">${escapeHTML(label)}</td>
      <td style="padding:0.5rem 0.75rem; vertical-align:middle;"><code style="background:var(--input-bg); padding:0.15rem 0.4rem; border-radius:4px; font-size:0.82rem;">${escapeHTML(cur)}</code></td>
      ${cell(nist)}
      ${cell(cis)}
      ${cell(pci)}
    </tr>`;
  }).join("");
}


function renderADRemediation(current, recommended, recommendations) {
  const keyLabels = {
    password_history:        "Enforce Password History",
    maximum_password_age:    "Maximum Password Age (days)",
    minimum_password_age:    "Minimum Password Age (days)",
    minimum_password_length: "Minimum Password Length",
    complexity_enabled:      "Password Complexity Required",
    reversible_encryption:   "Reversible Encryption"
  };

  const tbody = document.getElementById("ad-remediation-body");
  tbody.innerHTML = Object.entries(keyLabels).map(([key, label]) => {
    const cur = formatADCurrentValue(key, current[key]);
    const rec = formatADCurrentValue(key, recommended[key]);
    const changed = String(current[key]) !== String(recommended[key]);
    return `<tr>
      <td style="font-size:0.83rem; font-weight:500; color:var(--text-primary); padding:0.5rem 0.75rem;">${escapeHTML(label)}</td>
      <td style="padding:0.5rem 0.75rem;"><code style="background:var(--input-bg); padding:0.1rem 0.35rem; border-radius:4px; font-size:0.82rem;">${escapeHTML(cur)}</code></td>
      <td style="padding:0.5rem 0.75rem;">
        <code style="background:${changed ? "rgba(74,222,128,0.12)" : "var(--input-bg)"}; color:${changed ? "var(--green, #4ade80)" : "inherit"}; padding:0.1rem 0.35rem; border-radius:4px; font-size:0.82rem; font-weight:${changed ? "600" : "400"};">
          ${escapeHTML(rec)}
        </code>
      </td>
    </tr>`;
  }).join("");

  const recList = document.getElementById("ad-recommendations-list");
  recList.innerHTML = recommendations.map(r => {
    const priorityCls = r.priority === "high" ? "var(--red, #f87171)"
                      : r.priority === "medium" ? "var(--yellow)"
                      : "var(--green, #4ade80)";
    return `<li style="color:${priorityCls}; margin-bottom:0.35rem;">${escapeHTML(r.message)}</li>`;
  }).join("");
}


function formatADCurrentValue(key, val) {
  if (key === "complexity_enabled" || key === "reversible_encryption") {
    return val ? "Enabled" : "Disabled";
  }
  if (val === 0) return "0 (N/A / Disabled)";
  return String(val);
}

// Export Latest Compliance Report handler
document.getElementById("btn-export-compliance").addEventListener("click", async (e) => {
  const latest = await api("/api/compliance/latest");
  if (!latest || !latest.success || !latest.has_result) {
    e.preventDefault();
    toast("No compliance assessment has been performed yet.", "error");
  }
});


/* ══════════════════════════════════════════
   TASK 3 — AWS IAM POLICY ASSESSMENT
   ══════════════════════════════════════════ */

const awsAssessBtn = document.getElementById("aws-assess-btn");

awsAssessBtn.addEventListener("click", async () => {
  const body = {
    require_uppercase:         document.getElementById("aws-require-uppercase").value === "true",
    require_lowercase:         document.getElementById("aws-require-lowercase").value === "true",
    require_symbols:           document.getElementById("aws-require-symbols").value   === "true",
    require_numbers:           document.getElementById("aws-require-numbers").value   === "true",
    minimum_password_length:   parseInt(document.getElementById("aws-min-length").value, 10) || 0,
    password_reuse_prevention: parseInt(document.getElementById("aws-history").value,    10) || 0,
    maximum_password_age:      parseInt(document.getElementById("aws-max-age").value,    10) || 0
  };

  setLoading(awsAssessBtn, true);
  const data = await api("/api/compliance/assess-aws-iam-policy", "POST", body);
  setLoading(awsAssessBtn, false);

  if (!data || !data.success) {
    toast(data.error || "AWS IAM policy assessment failed.", "error");
    return;
  }

  // Show results container
  document.getElementById("aws-results-card").style.display = "block";

  // Disclaimer
  document.getElementById("aws-disclaimer").textContent = "⚠️ " + data.disclaimer;

  // Render Summary Alert
  const summaryAlert = document.getElementById("aws-summary-alert");
  const totalGaps = data.gaps_count;
  const passedCount = data.passed_count;

  summaryAlert.innerHTML = `
    <div style="font-weight: 600; font-size: 1rem; margin-bottom: 0.5rem; color: var(--text-primary);">
      📊 Assessment Summary: AWS IAM Policy
    </div>
    <div style="display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 1rem; margin-bottom: 0.75rem;">
      <div style="font-size: 0.85rem; color: var(--text-secondary);">
        Total Gaps: <strong style="color: ${totalGaps > 0 ? "var(--red)" : "var(--green)"};">${totalGaps}</strong>
      </div>
      <div style="font-size: 0.85rem; color: var(--text-secondary);">
        Passing Checks: <strong style="color: var(--green);">${passedCount} / 7</strong>
      </div>
      <div style="font-size: 0.85rem; color: var(--text-secondary);">
        Score / Alignment: <strong style="color: ${totalGaps > 0 ? "var(--orange)" : "var(--green)"};">${data.score}%</strong>
      </div>
    </div>

    <div style="font-size: 0.82rem; border-top: 1px dashed var(--border); padding-top: 0.75rem; color: var(--text-secondary);">
      <strong>📋 Remediation Recommendations:</strong>
      <ul style="padding-left: 1.2rem; margin-top: 0.35rem; line-height: 1.5;">
        ${data.recommendations.map(r => `
          <li style="color: ${r.startsWith("🔴") ? "var(--red)" : r.startsWith("🟠") ? "var(--orange)" : "var(--green)"};">${escapeHTML(r)}</li>
        `).join("")}
      </ul>
    </div>
  `;

  // Render Results Table
  const tbody = document.getElementById("aws-results-body");
  tbody.innerHTML = Object.entries(data.results).map(([key, setting]) => {
    const cls = getBadgeClassForAlign(setting.status);
    return `
      <tr>
        <td style="font-weight:500; color:var(--text-primary); font-size:0.83rem; padding:0.5rem 0.75rem;">${escapeHTML(setting.label)}</td>
        <td style="padding:0.5rem 0.75rem;"><code style="background:var(--input-bg); padding:0.15rem 0.4rem; border-radius:4px; font-size:0.82rem;">${escapeHTML(setting.current_value)}</code></td>
        <td style="padding:0.5rem 0.75rem; font-size:0.83rem;">${escapeHTML(setting.expected_value)}</td>
        <td style="padding:0.5rem 0.75rem;"><span class="comp-badge ${cls}">${escapeHTML(setting.status)}</span></td>
        <td style="padding:0.5rem 0.75rem; font-size:0.82rem; color:var(--text-secondary); line-height:1.35;">${escapeHTML(setting.remediation)}</td>
      </tr>
    `;
  }).join("");

  // Refresh Dashboard to reflect the latest run
  loadDashboard();

  toast("AWS IAM policy assessment complete.", "success");
});



/* ══════════════════════════════════════════
   TASK 4 — PCI DSS v3.2.1 KNOWLEDGE CHECK
   ══════════════════════════════════════════ */

let pciQuizData        = [];     // questions from API
let pciUserAnswers     = {};     // { "1": "A", "2": "C", ... }
let pciQuizInitialized = false;

function initializePCIQuiz() {
  if (pciQuizInitialized) return;
  pciQuizInitialized = true;

  // Event delegation for choosing answers (removes inline onchange)
  const container = document.getElementById("pci-quiz-container");
  if (container) {
    container.addEventListener("change", (e) => {
      if (e.target && e.target.type === "radio" && e.target.name.startsWith("q-")) {
        const questionId = e.target.name.split("-")[1];
        const letter     = e.target.value;
        pciSelectAnswer(questionId, letter);
      }
    });
  }

  // Submit button listener
  const submitBtn = document.getElementById("pci-quiz-submit-btn");
  if (submitBtn) {
    submitBtn.addEventListener("click", async () => {
      const total    = pciQuizData.length;
      const answered = Object.keys(pciUserAnswers).length;

      if (answered < total) {
        toast(`Please answer all ${total} questions before submitting.`, "error");
        return;
      }

      setLoading(submitBtn, true);
      const response = await api("/api/learn/pci-dss-quiz/submit", "POST", { answers: pciUserAnswers });
      setLoading(submitBtn, false);

      if (!response || !response.success) {
        toast(response?.error || "Quiz submission failed.", "error");
        return;
      }
      renderPCIQuizResults(response);
    });
  }

  // Scorecard delegation for retake button (removes inline onclick)
  const scoreCard = document.getElementById("pci-quiz-score-card");
  if (scoreCard) {
    scoreCard.addEventListener("click", (e) => {
      if (e.target && e.target.id === "pci-quiz-retake-btn") {
        retakePCIQuiz();
      }
    });
  }

  // Load the questions from the API
  loadPCIQuiz();
}

async function loadPCIQuiz() {
  const data = await api("/api/learn/pci-dss-quiz");
  if (!data || !data.success) {
    document.getElementById("pci-quiz-container").innerHTML =
      '<p style="color:var(--red);">Failed to load quiz questions. Please refresh the page.</p>';
    return;
  }
  pciQuizData = data.questions;
  renderPCIQuizQuestions(pciQuizData);
}

function renderPCIQuizQuestions(questions) {
  const container = document.getElementById("pci-quiz-container");
  const controls  = document.getElementById("pci-quiz-controls");

  pciUserAnswers = {};

  container.innerHTML = questions.map((q) => `
    <div class="quiz-question-card" id="qcard-${q.id}" style="
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 1rem 1.25rem;
      margin-bottom: 0.75rem;
      background: var(--card-bg);
    ">
      <p style="font-size: 0.85rem; color: var(--text-muted); margin-bottom: 0.35rem; font-weight:500;">
        Question ${q.id} of ${questions.length}
      </p>
      <p style="font-size: 0.95rem; font-weight: 600; color: var(--text-primary); margin-bottom: 0.85rem; line-height:1.4;">
        ${escapeHTML(q.question)}
      </p>
      <div class="quiz-options" style="display: flex; flex-direction: column; gap: 0.45rem;">
        ${q.options.map((opt) => {
          const letter = opt.charAt(0);
          return `
            <label class="quiz-option" id="qlabel-${q.id}-${letter}" style="
              display: flex; align-items: center; gap: 0.6rem;
              padding: 0.5rem 0.75rem;
              border: 1px solid var(--border);
              border-radius: 6px; cursor: pointer;
              font-size: 0.88rem; color: var(--text-secondary);
              transition: border-color 0.15s, background 0.15s;
            ">
              <input type="radio" name="q-${q.id}" value="${letter}"
                style="accent-color: var(--accent);" />
              ${escapeHTML(opt)}
            </label>`;
        }).join("")}
      </div>
    </div>
  `).join("");

  controls.style.display = "block";
  updatePCIProgressDisplay();
  document.getElementById("pci-quiz-results").style.display = "none";
}

function pciSelectAnswer(questionId, letter) {
  pciUserAnswers[String(questionId)] = letter;
  const card = document.getElementById(`qcard-${questionId}`);
  if (card) {
    card.querySelectorAll(".quiz-option").forEach(lbl => {
      lbl.style.borderColor = "var(--border)";
      lbl.style.background  = "";
    });
    const chosen = document.getElementById(`qlabel-${questionId}-${letter}`);
    if (chosen) {
      chosen.style.borderColor = "var(--accent)";
      chosen.style.background  = "rgba(99,102,241,0.08)";
    }
  }
  updatePCIProgressDisplay();
}

function updatePCIProgressDisplay() {
  const answered = Object.keys(pciUserAnswers).length;
  const total    = pciQuizData.length;
  document.getElementById("pci-quiz-progress").textContent =
    `${answered} of ${total} questions answered`;
}

function renderPCIQuizResults(data) {
  const resultsPanel = document.getElementById("pci-quiz-results");
  const scoreCard    = document.getElementById("pci-quiz-score-card");
  const detailPanel  = document.getElementById("pci-quiz-detail");

  resultsPanel.style.display = "block";
  resultsPanel.scrollIntoView({ behavior: "smooth", block: "start" });

  const pct       = data.percentage;
  const bgColor   = pct >= 80 ? "rgba(74,222,128,0.12)" : pct >= 60 ? "rgba(251,191,36,0.12)" : "rgba(248,113,113,0.12)";
  const border    = pct >= 80 ? "var(--green, #4ade80)" : pct >= 60 ? "var(--yellow)" : "var(--red)";
  const emoji     = pct >= 80 ? "🏆" : pct >= 60 ? "📘" : "📖";

  scoreCard.style.background = bgColor;
  scoreCard.style.border     = `1px solid ${border}`;
  scoreCard.innerHTML = `
    <div style="font-size: 1.5rem; text-align: center; margin-bottom: 0.5rem;">${emoji}</div>
    <div style="font-size: 1.2rem; font-weight: 700; text-align: center; color: var(--text-primary); margin-bottom: 0.25rem;">
      ${data.score} / ${data.total} &nbsp;·&nbsp; ${pct}%
    </div>
    <div style="text-align: center; font-size: 0.88rem; color: var(--text-secondary); margin-bottom: 0.5rem;">
      ${pct === 100 ? "Perfect score! Excellent knowledge of PCI DSS v3.2.1." :
        pct >= 80  ? "Great result! Review the explanations below to reinforce your knowledge." :
        pct >= 60  ? "Good effort. Read the explanations to fill the gaps." :
                     "Keep studying! Review the Quick Reference table and explanations below."}
    </div>
    <p style="text-align: center; color: var(--yellow); font-size: 0.78rem; margin-top: 0.5rem;">${escapeHTML(data.disclaimer)}</p>
    <div style="text-align: center; margin-top: 0.75rem;">
      <button class="btn-ghost sm" id="pci-quiz-retake-btn">🔄 Retake Quiz</button>
    </div>
  `;

  detailPanel.innerHTML = data.results.map((r) => {
    const correct     = r.is_correct;
    const rowBg       = correct ? "rgba(74,222,128,0.07)" : "rgba(248,113,113,0.07)";
    const rowBorder   = correct ? "var(--green, #4ade80)" : "var(--red)";
    const statusEmoji = correct ? "✅" : "❌";
    return `
      <div style="border:1px solid ${rowBorder}; border-radius:8px; padding:1rem; margin-bottom:0.65rem; background:${rowBg};">
        <p style="font-size:0.85rem; font-weight:600; color:var(--text-primary); margin-bottom:0.4rem; line-height:1.35;">
          ${statusEmoji} Q${r.id}. ${escapeHTML(r.question)}
        </p>
        <div style="font-size:0.82rem; display:flex; gap:1rem; flex-wrap:wrap; margin-bottom:0.5rem;">
          <span>Your answer: <strong style="color:${correct ? "var(--green, #4ade80)" : "var(--red)"};">${r.user_answer || "—"}</strong></span>
          <span>Correct answer: <strong style="color:var(--green, #4ade80);">${r.correct_answer}</strong></span>
        </div>
        <p style="font-size:0.8rem; color:var(--text-secondary); margin-bottom:0.3rem; line-height:1.45;">${escapeHTML(r.explanation)}</p>
        <p style="font-size:0.77rem; color:var(--text-muted);">📌 ${escapeHTML(r.reference)}</p>
      </div>`;
  }).join("");
}

function retakePCIQuiz() {
  pciUserAnswers = {};
  document.getElementById("pci-quiz-results").style.display = "none";
  renderPCIQuizQuestions(pciQuizData);
  document.getElementById("pci-quiz-container").scrollIntoView({ behavior: "smooth" });
}


/* ══════════════════════════════════════════
   MODULE 6 — WEB SECURITY ASSESSMENT
══════════════════════════════════════════ */
let websecAssessmentData = null;

async function runWebSecurityAssessment() {
  const runBtn = document.getElementById("run-websec-btn");
  const heroBtn = document.getElementById("run-websec-hero-btn");
  const lastRunEl = document.getElementById("websec-last-run");
  const container = document.getElementById("websec-findings-container");

  if (runBtn) setLoading(runBtn, true);
  if (heroBtn) setLoading(heroBtn, true);
  if (lastRunEl) lastRunEl.textContent = "Status: Running safe security audit…";

  try {
    const data = await api("/api/security-assessment", "GET");
    if (data.error) {
      toast(data.error, "error");
      if (lastRunEl) lastRunEl.textContent = "Status: Audit failed. Check server connectivity.";
      return;
    }

    websecAssessmentData = data;
    renderWebSecuritySummary(data);
    renderWebSecurityFindings(data.findings);
    toast(`Assessment complete: ${data.summary.pass}/${data.summary.total} checks passed (${data.summary.score}%)`, "success");
    if (lastRunEl) lastRunEl.textContent = `Status: Audited ${escapeHTML(data.timestamp)} (${data.environment})`;
  } catch (err) {
    console.error("Web security assessment error:", err);
    toast("Failed to run security assessment.", "error");
    if (lastRunEl) lastRunEl.textContent = "Status: Error executing assessment.";
  } finally {
    if (runBtn) setLoading(runBtn, false);
    if (heroBtn) setLoading(heroBtn, false);
  }
}

function renderWebSecuritySummary(data) {
  const s = data.summary;
  const scoreEl = document.getElementById("websec-score");
  const passEl = document.getElementById("websec-pass");
  const warnEl = document.getElementById("websec-warn");
  const failEl = document.getElementById("websec-fail");

  if (scoreEl) {
    scoreEl.textContent = `${s.score}%`;
    scoreEl.style.color = s.score >= 85 ? "var(--green)" : s.score >= 60 ? "var(--orange)" : "var(--red)";
  }
  if (passEl) passEl.textContent = s.pass;
  if (warnEl) warnEl.textContent = s.warning + s.not_verified;
  if (failEl) failEl.textContent = s.fail;
}

function renderWebSecurityFindings(findings) {
  const container = document.getElementById("websec-findings-container");
  if (!container) return;

  const catFilter = document.getElementById("websec-filter-category") ? document.getElementById("websec-filter-category").value : "ALL";
  const statFilter = document.getElementById("websec-filter-status") ? document.getElementById("websec-filter-status").value : "ALL";

  const filtered = findings.filter((f) => {
    const matchCat = catFilter === "ALL" || f.category === catFilter;
    const matchStat = statFilter === "ALL" || f.status === statFilter;
    return matchCat && matchStat;
  });

  if (filtered.length === 0) {
    container.innerHTML = `
      <div class="card" style="text-align:center; padding:2rem; color:var(--text-muted); font-style:italic;">
        No checks match the selected category and status filters.
      </div>`;
    return;
  }

  container.innerHTML = filtered.map((f) => {
    const statusClass = f.status.toLowerCase();
    const statusLabel = f.status.replace("_", " ");
    const statusIcon = f.status === "PASS" ? "✓" : f.status === "FAIL" ? "✗" : "⚠";
    const sevClass = f.severity.toLowerCase();

    return `
      <div class="websec-card" data-category="${escapeHTML(f.category)}" data-status="${escapeHTML(f.status)}">
        <div class="websec-card-header">
          <div class="websec-card-title">
            <span>${escapeHTML(f.id)}</span>
            <span>•</span>
            <span>${escapeHTML(f.title)}</span>
          </div>
          <div class="websec-meta-row">
            <span class="websec-badge ${statusClass}">
              <span>${statusIcon}</span> ${escapeHTML(statusLabel)}
            </span>
            <span class="websec-severity ${sevClass}">
              ${escapeHTML(f.severity)}
            </span>
            <span style="font-size:0.75rem; color:var(--text-muted); font-family:var(--font-code);">
              [${escapeHTML(f.verification_method)}]
            </span>
          </div>
        </div>

        <p class="websec-desc">${escapeHTML(f.description)}</p>

        <div style="font-size:0.75rem; text-transform:uppercase; letter-spacing:0.05em; color:var(--text-muted); font-weight:600; margin-bottom:0.25rem;">
          Observed Configuration / Evidence:
        </div>
        <div class="websec-evidence-box">${escapeHTML(f.evidence)}</div>

        <details class="websec-remediation" style="cursor:pointer;">
          <summary style="font-weight:600; color:var(--text-primary); list-style:none; display:flex; align-items:center; gap:0.4rem;">
            <span>▶</span> Recommended Remediation & Guidance
          </summary>
          <div style="margin-top:0.5rem; padding-top:0.4rem; border-top:1px solid rgba(255,255,255,0.06);">
            ${escapeHTML(f.recommendation)}
          </div>
        </details>
      </div>`;
  }).join("");
}

// Event listeners for Web Security Assessment
const runWebsecBtn = document.getElementById("run-websec-btn");
if (runWebsecBtn) {
  runWebsecBtn.addEventListener("click", runWebSecurityAssessment);
}

const runWebsecHeroBtn = document.getElementById("run-websec-hero-btn");
if (runWebsecHeroBtn) {
  runWebsecHeroBtn.addEventListener("click", runWebSecurityAssessment);
}

const filterCatEl = document.getElementById("websec-filter-category");
if (filterCatEl) {
  filterCatEl.addEventListener("change", () => {
    if (websecAssessmentData && websecAssessmentData.findings) {
      renderWebSecurityFindings(websecAssessmentData.findings);
    }
  });
}

const filterStatEl = document.getElementById("websec-filter-status");
if (filterStatEl) {
  filterStatEl.addEventListener("change", () => {
    if (websecAssessmentData && websecAssessmentData.findings) {
      renderWebSecurityFindings(websecAssessmentData.findings);
    }
  });
}



