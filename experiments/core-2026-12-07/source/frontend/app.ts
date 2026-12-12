import type { CheckSource, CheckStatus } from "../src/security";
import type { SecurityEvent } from "../src/db";
interface Observation { fingerprint: string | null; durationMs: number | null; reason: string | null }
interface CheckResult { status: CheckStatus; enrolled: string | null; observed: string | null; checkedAt: number; durationMs: number | null; reason: string | null; source: CheckSource; eventId: number }
const detect = document.body.dataset.mode === "detect";
const csrf = document.querySelector<HTMLMetaElement>('meta[name="csrf-token"]')!.content;
const status = document.querySelector<HTMLElement>("#collection-status");
const say = (message: string) => { if (status) status.textContent = message; };
const set = (id: string, value: unknown) => {
  const element = document.getElementById(id);
  if (element) element.textContent = String(value ?? "—");
};
function showResult(result: CheckResult) {
  set("enrolled-fp", result.enrolled);
  set("observed-fp", result.observed);
  set("check-status", result.status);
  document.getElementById("check-status")?.classList.toggle("alert", result.status === "mismatch");
  set("checked-at", new Date(result.checkedAt).toISOString());
  set("duration", result.durationMs);
}
function report(obs: Observation, source: CheckSource) {
  return fetch("/api/fingerprint/check", {
    method: "POST", headers: { "content-type": "application/json", "x-csrf-token": csrf },
    body: JSON.stringify({ ...obs, source }), credentials: "same-origin",
  });
}

// Lazy import ensures baseline mode never loads or initializes FingerprintJS.
// Only visitorId crosses the network; raw components stay in browser memory.
let agent: Promise<import("@fingerprintjs/fingerprintjs").Agent> | undefined;
function getAgent() {
  // v5.0.1 implements monitoring but omits it from its public LoadOptions type.
  const options = { monitoring: false, debug: false };
  return agent ??= import("@fingerprintjs/fingerprintjs").then(module => module.default.load(options));
}
async function collect(): Promise<Observation> {
  const start = performance.now();
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const result = await Promise.race([
      getAgent().then(fp => fp.get()),
      new Promise<never>((_, reject) => { timer = setTimeout(() => reject(new Error("timeout")), 5000); }),
    ]);
    return { fingerprint: result.visitorId, durationMs: performance.now() - start, reason: null };
  } catch (error) {
    return { fingerprint: null, durationMs: performance.now() - start, reason: error instanceof Error && error.message === "timeout" ? "timeout" : "collection_failed" };
  } finally { clearTimeout(timer); }
}

const loginForm = document.querySelector<HTMLFormElement>("#login-form");
if (loginForm) {
  const button = loginForm.querySelector<HTMLButtonElement>('button[type="submit"]')!;
  loginForm.addEventListener("submit", async event => {
    if (!detect) return;
    event.preventDefault();
    if (button.disabled) return;
    button.disabled = true;
    say("Collecting fingerprint…");
    const obs = await collect();
    for (const [name, value] of Object.entries(obs)) {
      const input = loginForm.elements.namedItem(name) as HTMLInputElement;
      input.value = value == null ? "" : String(value);
    }
    say(obs.fingerprint ? "Fingerprint collected. Logging in…" : "Fingerprint unavailable. Logging in with an unenrolled session…");
    // Native submission preserves the ordinary credential-validation flow.
    HTMLFormElement.prototype.submit.call(loginForm);
  });
}

const checkButton = document.querySelector<HTMLButtonElement>("#check-fingerprint");
async function check() {
  if (!checkButton || checkButton.disabled) return;
  checkButton.disabled = true;
  say("Collecting fingerprint…");
  try {
    const obs = await collect();
    const response = await report(obs, "browser");
    if (response.status === 401) { location.assign("/login"); return; }
    if (!response.ok) throw new Error("check_failed");
    const result: CheckResult = await response.json();
    showResult(result);
    say(`Server result: ${result.status}${result.reason ? ` (${result.reason})` : ""}. Event recorded. Refresh tables to view it.`);
  } catch {
    // A failed HTTP request is not recorded as a successful observation.
    say("Check could not reach the server. No result confirmed; retry or reload.");
  } finally { checkButton.disabled = false; }
}
if (checkButton && detect) {
  checkButton.addEventListener("click", check);
  void check();
}

// Testing actions are explicit and never run on navigation or refresh. They
// submit ordinary reports; comparison and session validity stay on the server.
const testButtons = [...document.querySelectorAll<HTMLButtonElement>("[data-test-action]")];
async function refreshEvents() {
  try {
    const response = await fetch("/api/events", { credentials: "same-origin" });
    if (!response.ok) throw new Error();
    const { events }: { events: SecurityEvent[] } = await response.json();
    const rows = events.map(event => {
      const row = document.createElement("tr");
      const values = [event.id, new Date(event.at).toISOString(), event.session_ref, event.mode,
        event.type, event.source, event.outcome, event.enrolled_fp, event.observed_fp, event.duration_ms, event.reason];
      for (const [index, value] of values.entries()) {
        const cell = document.createElement("td");
        cell.textContent = String(value ?? "—");
        if (index === 6 && event.outcome === "mismatch") cell.classList.add("alert");
        row.append(cell);
      }
      return row;
    });
    document.getElementById("security-event-rows")!.replaceChildren(...rows);
    set("events-status", "Events updated. No fingerprint check was triggered by refreshing this list.");
  } catch { set("events-status", "Could not refresh events. The table may be stale; your session may have expired or been revoked."); }
}

async function probeAccess() {
  try {
    // Uses protected backend validation without loading the dashboard and
    // triggering a second fingerprint observation that hides the test result.
    const response = await fetch("/api/sessions", { credentials: "same-origin" });
    set("protected-access", response.ok ? `Granted (HTTP ${response.status})` : `Denied (HTTP ${response.status})`);
  } catch { set("protected-access", "Unknown — could not reach the server"); }
}

async function runTest(button: HTMLButtonElement) {
  const action = button.dataset.testAction as CheckSource;
  const disabledStates = testButtons.map(button => button.disabled);
  testButtons.forEach(button => { button.disabled = true; });
  set("test-action", `${button.textContent} (${action === "browser" ? "browser report" : "synthetic report"})`);
  set("test-event", "No new result confirmed yet");
  set("protected-access", "Checking…");
  set("test-explanation", "Waiting for the server result.");
  say(detect && action === "browser" ? "Collecting actual browser fingerprint…" : "Sending test report…");
  try {
    let obs: Observation = { fingerprint: null, durationMs: null, reason: null };
    const value = document.getElementById("enrolled-fp")!.textContent ?? "";
    const enrolled = /^[0-9a-f]{32}$/.test(value) ? value : null;
    if (detect && action === "browser") obs = await collect();
    if (detect && action === "simulated_different") {
      do {
        obs.fingerprint = [...crypto.getRandomValues(new Uint8Array(16))].map(byte => byte.toString(16).padStart(2, "0")).join("");
      } while (obs.fingerprint === enrolled);
    }
    if (detect && action === "simulated_replay") obs.fingerprint = enrolled;
    const response = await report(obs, action);
    if (!response.ok) throw new Error(`Request rejected (HTTP ${response.status}). Log in again if the session is invalid.`);
    const result: CheckResult = await response.json();
    showResult(result);
    set("test-event", `#${result.eventId} · ${result.source}`);
    const explanations: Record<CheckStatus, string> = {
      match: action === "simulated_replay" ? "The replayed enrollment matched. A match does not prove this browser's identity." : "The reported fingerprint matches the original enrollment.",
      mismatch: "Mismatch alert recorded. Detection-only mode keeps the session valid; enrollment is unchanged.",
      unavailable: "No valid fingerprint was reported. This is unavailable data, not a mismatch or match.",
      unenrolled: "There is no login-time enrollment. Log in again to establish a baseline; this report cannot enroll it.",
      disabled: "Baseline mode ignored the fingerprint report. No collection or comparison was performed.",
    };
    set("test-explanation", explanations[result.status]);
    say(`Server result: ${result.status}. Event #${result.eventId} recorded.`);
  } catch (error) {
    set("test-explanation", "No new comparison result confirmed. The latest-check fields above show the previous observation.");
    say(error instanceof Error ? error.message : "Test could not reach the server.");
  } finally {
    await Promise.all([probeAccess(), refreshEvents()]);
    testButtons.forEach((button, index) => { button.disabled = disabledStates[index]; });
  }
}
for (const button of testButtons) button.addEventListener("click", () => { void runTest(button); });
document.getElementById("refresh-events")?.addEventListener("click", () => { void refreshEvents(); });
