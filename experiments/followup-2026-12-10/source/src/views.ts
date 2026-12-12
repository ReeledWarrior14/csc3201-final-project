import type { Mode } from "./config";
import type { SecurityEvent, Session, Store } from "./db";

export const escapeHtml = (value: unknown) => String(value ?? "").replace(/[&<>"']/g, c =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);
const e = escapeHtml;
const time = (value: number | null) => value == null ? "—" : new Date(value).toISOString();
const fp = (value: string | null) => value ?? "—";

function page(title: string, csrf: string, mode: Mode, content: string) {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <meta name="csrf-token" content="${e(csrf)}"><title>${e(title)} · Session security lab</title>
    <link rel="stylesheet" href="/static/style.css"><script type="module" src="/static/app.js"></script>
    </head><body data-mode="${mode}"><header><h1>Session security lab</h1>
    <p>Browser fingerprinting as an additional session anomaly signal</p></header><main>${content}</main>
    <footer>Standalone experiment environment. Use only disposable accounts and sessions you control.</footer></body></html>`;
}

export function loginPage(csrf: string, mode: Mode, error = "") {
  return page("Login", csrf, mode, `<h2>Login</h2><p>New session mode: <strong>${mode}</strong></p>
    ${error ? `<p role="alert">${e(error)}</p>` : ""}
    <form id="login-form" method="post" action="/login">
      <input type="hidden" name="csrf" value="${e(csrf)}">
      <input type="hidden" name="fingerprint" value="">
      <input type="hidden" name="durationMs" value="">
      <input type="hidden" name="reason" value="javascript_unavailable">
      <label>Username <input name="username" autocomplete="username" required maxlength="80"></label>
      <label>Password <input type="password" name="password" autocomplete="current-password" required maxlength="256"></label>
      <button type="submit">Log in</button><p id="collection-status" role="status"></p>
    </form><noscript><p>JavaScript is disabled. Detection sessions will be explicitly unenrolled.</p></noscript>
    <p>Use an account created by <code>bun run seed</code>.</p>`);
}

function eventTable(events: SecurityEvent[]) {
  const rows = events.map(row => `<tr><td>${row.id}</td><td>${time(row.at)}</td><td><code>${e(row.session_ref)}</code></td>
    <td>${row.mode}</td><td>${e(row.type)}</td><td>${e(row.source ?? "—")}</td><td class="${row.outcome === "mismatch" ? "alert" : ""}">${e(row.outcome)}</td>
    <td><code>${e(fp(row.enrolled_fp))}</code></td><td><code>${e(fp(row.observed_fp))}</code></td>
    <td>${row.duration_ms ?? "—"}</td><td>${e(row.reason ?? "—")}</td></tr>`).join("");
  return `<div class="scroll"><table><thead><tr>
    <th>ID</th><th>Time (UTC)</th><th>Session</th><th>Mode</th><th>Event</th><th>Reported source</th><th>Outcome</th>
    <th>Enrolled</th><th>Observed</th><th>Collection ms</th><th>Reason</th></tr></thead>
    <tbody id="security-event-rows">${rows || '<tr><td colspan="11">No events.</td></tr>'}</tbody></table></div>`;
}

export function testingPage(store: Store, s: Session) {
  return page("Testing", s.csrf_token, s.mode, `<div class="bar"><h2>Testing · ${e(store.username(s.user_id))}</h2>
    <a href="/dashboard">Back to dashboard</a></div>
    <p>Run a real check or submit a clearly labeled synthetic report. This page does not check automatically,
    including when refreshed. Simulations test application behavior; use two actual browsers to measure fingerprint differences.</p>
    <dl><dt>Session reference</dt><dd><code>${e(s.ref)}</code></dd><dt>Monitoring mode</dt><dd>${s.mode}</dd>
    <dt>Enrolled fingerprint</dt><dd><code id="enrolled-fp">${e(fp(s.enrolled_fp))}</code></dd>
    <dt>Last observed fingerprint</dt><dd><code id="observed-fp">${e(fp(s.last_fp))}</code></dd>
    <dt>Latest check</dt><dd id="check-status">${e(s.last_status)}</dd>
    <dt>Checked at</dt><dd id="checked-at">${time(s.checked_at)}</dd>
    <dt>Collection duration (ms)</dt><dd id="duration">${s.duration_ms ?? "—"}</dd></dl>
    ${s.mode === "baseline" ? '<p>Baseline mode: every action returns disabled. No browser fingerprint will be collected.</p>' :
      !s.enrolled_fp ? '<p role="alert">This session is unenrolled. Log in again with successful collection to test match/mismatch; subsequent reports cannot establish enrollment.</p>' : ''}
    <div class="test-actions">
      <button data-test-action="browser">Check actual browser</button>
      <button data-test-action="simulated_different">Simulate different fingerprint</button>
      <button data-test-action="simulated_missing">Send missing fingerprint</button>
      <button data-test-action="simulated_replay"${s.mode === "detect" && !s.enrolled_fp ? ' disabled' : ''}>Replay enrolled fingerprint</button>
    </div>
    <p>Different fingerprint: sends a new identifier, producing mismatch when enrolled. Missing: sends no identifier.
    Replay: sends the stored enrollment, illustrating spoofability. Synthetic actions do not collect a fingerprint or record a collection time.</p>
    <p id="collection-status" role="status">Choose an action to run a check.</p>
    <dl><dt>Action</dt><dd id="test-action">—</dd><dt>Resulting event</dt><dd id="test-event">—</dd>
    <dt>Protected access</dt><dd id="protected-access">Not tested yet</dd></dl>
    <p id="test-explanation">Detection-only mismatches log an alert and continue to permit access.</p>
    <noscript><p>JavaScript is needed for these testing controls.</p></noscript>
    <div class="bar"><h2>Security events</h2><a href="/api/events/export.csv">Export all events as CSV</a></div>
    <p>Latest 100 events for this account. The list updates after each action. Reported source is client-supplied metadata,
    not verified ground truth; older events may be unlabeled.</p>
    <button id="refresh-events">Refresh events without a fingerprint check</button><p id="events-status" role="status"></p>
    ${eventTable(store.events(s.user_id))}`);
}

export function dashboard(store: Store, s: Session) {
  const sessions = store.sessions(s.user_id);
  const events = store.events(s.user_id);
  const sessionRows = sessions.map(row => {
    const status = row.revoked_at ? "revoked" : row.expires_at <= Date.now() ? "expired" : "active";
    return `<tr><td><code>${e(row.ref)}</code>${row.ref === s.ref ? " (current)" : ""}</td>
      <td>${row.mode}</td><td>${status}</td><td>${time(row.created_at)}</td><td>${time(row.last_activity)}</td>
      <td>${time(row.expires_at)}</td><td>${status === "active" ? `<form method="post" action="/api/sessions/${row.ref}/revoke">
      <input type="hidden" name="csrf" value="${e(s.csrf_token)}"><button>Revoke${row.ref === s.ref ? " current session" : ""}</button></form>` : "—"}</td></tr>`;
  }).join("");
  return page("Dashboard", s.csrf_token, s.mode, `<div class="bar"><h2>Dashboard · ${e(store.username(s.user_id))}</h2>
    <form method="post" action="/logout"><input type="hidden" name="csrf" value="${e(s.csrf_token)}"><button>Log out</button></form></div>
    <p><a href="/testing">Open Testing page</a> to simulate fingerprint anomalies and see results immediately.</p>
    <dl><dt>Session reference</dt><dd><code>${e(s.ref)}</code></dd><dt>Monitoring mode</dt><dd>${s.mode} (selected at login)</dd>
    <dt>Enrolled fingerprint</dt><dd><code id="enrolled-fp">${e(fp(s.enrolled_fp))}</code></dd>
    <dt>Last observed fingerprint</dt><dd><code id="observed-fp">${e(fp(s.last_fp))}</code></dd>
    <dt>Latest check</dt><dd id="check-status">${e(s.last_status)}</dd>
    <dt>Checked at</dt><dd id="checked-at">${time(s.checked_at)}</dd><dt>Collection duration (ms)</dt><dd id="duration">${s.duration_ms ?? "—"}</dd>
    <dt>Created</dt><dd>${time(s.created_at)}</dd><dt>Last activity</dt><dd>${time(s.last_activity)}</dd><dt>Expires</dt><dd>${time(s.expires_at)}</dd></dl>
    ${s.mode === "detect" ? `<button id="check-fingerprint">Check fingerprint</button><p id="collection-status" role="status"></p>
    <noscript><p>No checkpoint observation is sent while JavaScript is disabled.</p></noscript>` : `<p>Baseline mode: fingerprint collection and comparison are disabled.</p>`}
    <p>Detection mode logs mismatches and permits access. An alert is an anomaly, not proof of hijacking.
    Checks observe dashboard/checkpoint interactions only. Reported identifiers can be spoofed or omitted.</p>
    <h2>Account sessions</h2><p>Revocation takes effect on the next protected request.</p><div class="scroll"><table><thead><tr>
    <th>Reference</th><th>Mode</th><th>Status</th><th>Created</th><th>Last activity</th><th>Expires</th><th>Action</th></tr></thead><tbody>${sessionRows}</tbody></table></div>
    <div class="bar"><h2>Security events</h2><a href="/api/events/export.csv">Export all events as CSV</a></div>
    <p>Latest 100 events for this account. <a href="/dashboard">Refresh tables</a> after checks or activity in another browser.
    Exports contain pseudonymous fingerprint identifiers; keep them local. Reported sources are client-supplied labels.</p>${eventTable(events)}`);
}
