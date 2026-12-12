import { afterEach, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { createApp } from "../src/app";
import { readConfig, type Mode } from "../src/config";
import { openDatabase, Store } from "../src/db";
import { hashToken } from "../src/security";

const origin = "http://127.0.0.1:3000";
const password = "disposable-test-password";
const passwordHash = Bun.password.hashSync(password, { algorithm: "argon2id" });
const fingerprintA = "a".repeat(32);
const fingerprintB = "b".repeat(32);
const databases: ReturnType<typeof openDatabase>[] = [];
afterEach(() => { for (const db of databases.splice(0)) db.close(); });

function lab(mode: Mode = "detect") {
  const db = openDatabase(":memory:");
  databases.push(db);
  for (const username of ["alice", "bob"])
    db.query("INSERT INTO users(username,password_hash) VALUES(?,?)").run(username, passwordHash);
  const store = new Store(db);
  const app = createApp(store, { ...readConfig({ APP_ORIGIN: origin }), mode, dbPath: ":memory:" });
  const get = (path: string, cookie = "") => app(new Request(origin + path, { headers: { cookie } }));
  const post = (path: string, cookie: string, csrf: string, body: Record<string, unknown> = {}, requestOrigin = origin) =>
    app(new Request(origin + path, { method: "POST", headers: {
      cookie, origin: requestOrigin, "content-type": "application/json", "x-csrf-token": csrf,
    }, body: JSON.stringify(body) }));
  async function challenge() {
    const page = await get("/login");
    const html = await page.text();
    const csrf = html.match(/name="csrf-token" content="([^"]+)"/)?.[1];
    if (!csrf) throw new Error("Login form missing CSRF token.");
    const cookie = page.headers.getSetCookie().find(value => value.startsWith("lab_login_csrf="))?.split(";")[0];
    if (!cookie) throw new Error("Login challenge cookie missing.");
    return { csrf, cookie };
  }
  async function login(username = "alice", fingerprint: string | null = fingerprintA) {
    const preauth = await challenge();
    const form = new URLSearchParams({ username, password, csrf: preauth.csrf,
      fingerprint: fingerprint ?? "", durationMs: "12.5" });
    const response = await app(new Request(origin + "/login", { method: "POST",
      headers: { cookie: preauth.cookie, origin }, body: form }));
    expect(response.status).toBe(303);
    const cookie = response.headers.getSetCookie().find(value => value.startsWith("lab_session="))?.split(";")[0];
    if (!cookie) throw new Error("Session cookie missing.");
    const dashboard = await get("/dashboard", cookie);
    expect(dashboard.status).toBe(200);
    const html = await dashboard.text();
    const csrf = html.match(/name="csrf-token" content="([^"]+)"/)?.[1];
    if (!csrf) throw new Error("Dashboard missing session CSRF token.");
    const list = await (await get("/api/sessions", cookie)).json();
    return { cookie, csrf, ref: list.current as string };
  }
  return { db, store, app, get, post, challenge, login };
}

test("enrollment matches, mismatches log without denying access, and the enrollment stays fixed", async () => {
  const l = lab();
  const s = await l.login();
  const enrolled = l.store.byRef(s.ref)!;
  expect(enrolled.duration_ms).toBe(13);
  expect(enrolled.checked_at).toBeNull();
  expect(enrolled.last_status).toBe("not_checked");
  const match = await l.post("/api/fingerprint/check", s.cookie, s.csrf, { fingerprint: fingerprintA, durationMs: 8.4 });
  expect((await match.json()).status).toBe("match");
  const mismatch = await l.post("/api/fingerprint/check", s.cookie, s.csrf, { fingerprint: fingerprintB });
  expect((await mismatch.json()).status).toBe("mismatch");
  expect((await l.get("/dashboard", s.cookie)).status).toBe(200);
  const record = l.store.byRef(s.ref)!;
  expect(record.enrolled_fp).toBe(fingerprintA);
  expect(record.last_fp).toBe(fingerprintB);
  expect(record.revoked_at).toBeNull();
  const events = await (await l.get("/api/events", s.cookie)).json();
  expect(events.events.some((event: { outcome: string }) => event.outcome === "mismatch")).toBe(true);
  const after = await l.post("/api/fingerprint/check", s.cookie, s.csrf, { fingerprint: fingerprintA });
  expect((await after.json()).status).toBe("match");
});

test("missing and malformed observations are unavailable; failed enrollment cannot enroll on a later check", async () => {
  const l = lab();
  const enrolled = await l.login();
  for (const fingerprint of [null, "", "bad", 42]) {
    const result = await l.post("/api/fingerprint/check", enrolled.cookie, enrolled.csrf, { fingerprint });
    expect((await result.json()).status).toBe("unavailable");
  }
  const unenrolled = await l.login("alice", null);
  const result = await l.post("/api/fingerprint/check", unenrolled.cookie, unenrolled.csrf, { fingerprint: fingerprintA });
  expect((await result.json()).status).toBe("unenrolled");
  expect(l.store.byRef(unenrolled.ref)!.enrolled_fp).toBeNull();
});

test("baseline discards fingerprint enrollment and checks while retaining normal authentication", async () => {
  const l = lab("baseline");
  const s = await l.login();
  expect(l.store.byRef(s.ref)!.enrolled_fp).toBeNull();
  const result = await l.post("/api/fingerprint/check", s.cookie, s.csrf, { fingerprint: fingerprintB, durationMs: 12 });
  const data = await result.json();
  expect(data.status).toBe("disabled");
  expect(data.observed).toBeNull();
  expect(data.durationMs).toBeNull();
  expect((await l.get("/api/sessions")).status).toBe(401);
  expect((await l.get("/dashboard", s.cookie)).status).toBe(200);
  expect(l.store.events(l.store.byRef(s.ref)!.user_id).every(event => event.outcome === "disabled")).toBe(true);
});

test("login requires its signed CSRF challenge, correct origin and valid credentials", async () => {
  const l = lab();
  expect((await l.post("/login", "", "", { username: "alice", password })).status).toBe(403);
  const preauth = await l.challenge();
  const body = { username: "alice", password, csrf: preauth.csrf, fingerprint: fingerprintA };
  expect((await l.post("/login", preauth.cookie, "", body, "https://untrusted.example")).status).toBe(403);
  expect((await l.post("/login", preauth.cookie, "", { ...body, csrf: "incorrect" })).status).toBe(403);
  expect((await l.post("/login", preauth.cookie, "", { ...body, password: "incorrect" })).status).toBe(401);
  expect(l.db.query("SELECT count(*) AS count FROM sessions").get()).toEqual({ count: 0 });
});

test("state-changing routes require session CSRF and origin; logout invalidates subsequent access", async () => {
  const l = lab();
  const s = await l.login();
  for (const path of ["/api/fingerprint/check", "/logout", `/api/sessions/${s.ref}/revoke`]) {
    expect((await l.post(path, s.cookie, "", { fingerprint: fingerprintA })).status).toBe(403);
    expect((await l.post(path, s.cookie, s.csrf, {}, "https://untrusted.example")).status).toBe(403);
  }
  expect((await l.get("/dashboard", s.cookie)).status).toBe(200);
  const response = await l.post("/logout", s.cookie, s.csrf);
  expect(response.status).toBe(303);
  expect(response.headers.getSetCookie().some(value => value.includes("Max-Age=0"))).toBe(true);
  expect((await l.get("/api/sessions", s.cookie)).status).toBe(401);
  expect((await l.post("/api/fingerprint/check", s.cookie, s.csrf, { fingerprint: fingerprintA })).status).toBe(401);
  expect((await l.get("/dashboard", s.cookie)).headers.get("location")).toBe("/login");
});

test("independent sessions have separate enrollment, enforce revocation ownership, and omit credentials", async () => {
  const l = lab();
  const aliceA = await l.login("alice", fingerprintA);
  const aliceB = await l.login("alice", fingerprintB);
  const bob = await l.login("bob", fingerprintA);
  expect(aliceA.ref === aliceB.ref).toBe(false);
  const result = await l.post("/api/fingerprint/check", aliceB.cookie, aliceB.csrf, { fingerprint: fingerprintB });
  expect((await result.json()).status).toBe("match");
  expect((await l.post(`/api/sessions/${bob.ref}/revoke`, aliceA.cookie, aliceA.csrf)).status).toBe(404);
  expect((await l.get("/dashboard", bob.cookie)).status).toBe(200);
  for (const path of ["/dashboard", "/api/sessions", "/api/events", "/api/events/export.csv"]) {
    const response = await l.get(path, aliceA.cookie);
    expect(response.status).toBe(200);
    const text = await response.text();
    expect(text.includes(aliceA.cookie.slice("lab_session=".length))).toBe(false);
    expect(text.includes("token_hash")).toBe(false);
    expect(text.includes(bob.ref)).toBe(false);
  }
  expect((await l.post(`/api/sessions/${aliceB.ref}/revoke`, aliceA.cookie, aliceA.csrf)).status).toBe(303);
  expect((await l.get("/api/sessions", aliceB.cookie)).status).toBe(401);
  expect((await l.post("/api/fingerprint/check", aliceB.cookie, aliceB.csrf, { fingerprint: fingerprintB })).status).toBe(401);
  expect((await l.get("/dashboard", aliceA.cookie)).status).toBe(200);
  expect((await l.post(`/api/sessions/${aliceA.ref}/revoke`, aliceA.cookie, aliceA.csrf)).headers.get("location")).toBe("/login");
  expect((await l.get("/api/sessions", aliceA.cookie)).status).toBe(401);
});

test("expired, fabricated, and absent session credentials cannot access protected endpoints", async () => {
  const l = lab();
  const s = await l.login();
  const raw = s.cookie.slice("lab_session=".length);
  const record = l.store.byRef(s.ref)!;
  expect(record.token_hash === raw).toBe(false);
  expect(record.token_hash === hashToken(raw)).toBe(true);
  l.db.query("UPDATE sessions SET expires_at=? WHERE ref=?").run(Date.now() - 1, s.ref);
  for (const cookie of [s.cookie, "lab_session=" + "x".repeat(43), ""]) {
    for (const path of ["/api/sessions", "/api/events", "/api/events/export.csv"])
      expect((await l.get(path, cookie)).status).toBe(401);
    expect((await l.post("/api/fingerprint/check", cookie, s.csrf, { fingerprint: fingerprintA })).status).toBe(401);
  }
});

test("Testing page is protected, offers four manual actions, and renders without recording a check", async () => {
  const l = lab();
  expect((await l.get("/testing")).headers.get("location")).toBe("/login");
  const s = await l.login();
  const before = l.store.events(l.store.byRef(s.ref)!.user_id).length;
  const page = await l.get("/testing", s.cookie);
  expect(page.status).toBe(200);
  const html = await page.text();
  for (const label of ["Check actual browser", "Simulate different fingerprint", "Send missing fingerprint", "Replay enrolled fingerprint"])
    expect(html.includes(label)).toBe(true);
  expect(html.includes('id="check-fingerprint"')).toBe(false);
  expect(html.includes("This page does not check automatically")).toBe(true);
  expect(l.store.events(l.store.byRef(s.ref)!.user_id).length).toBe(before);
  await l.post("/logout", s.cookie, s.csrf);
  expect((await l.get("/testing", s.cookie)).headers.get("location")).toBe("/login");
});

test("simulation sources label events without controlling comparison or bypassing authentication", async () => {
  const l = lab();
  const s = await l.login();
  const reports = [
    { source: "simulated_different", fingerprint: fingerprintB, expected: "mismatch" },
    { source: "simulated_missing", fingerprint: null, expected: "unavailable" },
    { source: "simulated_replay", fingerprint: fingerprintA, expected: "match" },
    // An action label cannot assert that the identifier matches enrollment.
    { source: "simulated_replay", fingerprint: fingerprintB, expected: "mismatch" },
    { source: "simulated_different", fingerprint: fingerprintA, expected: "match" },
  ] as const;
  for (const report of reports) {
    const response = await l.post("/api/fingerprint/check", s.cookie, s.csrf, { ...report, durationMs: 123 });
    expect(response.status).toBe(200);
    const result = await response.json();
    expect(result.status).toBe(report.expected);
    expect(result.source).toBe(report.source);
    expect(result.durationMs).toBeNull();
    const event = l.store.events(l.store.byRef(s.ref)!.user_id).find(row => row.id === result.eventId)!;
    expect(event.source).toBe(report.source);
    expect(event.outcome).toBe(report.expected);
    expect(event.duration_ms).toBeNull();
    expect(l.store.byRef(s.ref)!.enrolled_fp).toBe(fingerprintA);
    expect((await l.get("/testing", s.cookie)).status).toBe(200);
  }
  const real = await l.post("/api/fingerprint/check", s.cookie, s.csrf,
    { source: "browser", fingerprint: fingerprintA, durationMs: 7.5 });
  expect((await real.json()).durationMs).toBe(8);
  const unknown = await l.post("/api/fingerprint/check", s.cookie, s.csrf,
    { source: "<untrusted source>", fingerprint: fingerprintA });
  expect((await unknown.json()).source).toBe("unspecified");
  const csv = await (await l.get("/api/events/export.csv", s.cookie)).text();
  expect(csv.split("\r\n")[0].split(",").includes("source")).toBe(true);
  for (const source of ["browser", "simulated_different", "simulated_missing", "simulated_replay", "unspecified"])
    expect(csv.includes(`"${source}"`)).toBe(true);
  expect((await l.post("/api/fingerprint/check", s.cookie, "",
    { source: "simulated_replay", fingerprint: fingerprintA })).status).toBe(403);
  expect((await l.post("/api/fingerprint/check", "", s.csrf,
    { source: "simulated_replay", fingerprint: fingerprintA })).status).toBe(401);
});

test("baseline Testing actions stay disabled while retaining their source labels", async () => {
  const l = lab("baseline");
  const s = await l.login();
  const html = await (await l.get("/testing", s.cookie)).text();
  expect(html.includes("Baseline mode: every action returns disabled")).toBe(true);
  for (const source of ["browser", "simulated_different", "simulated_missing", "simulated_replay"] as const) {
    const response = await l.post("/api/fingerprint/check", s.cookie, s.csrf,
      { source, fingerprint: fingerprintB, durationMs: 123 });
    const result = await response.json();
    expect(result.status).toBe("disabled");
    expect(result.observed).toBeNull();
    expect(result.durationMs).toBeNull();
    expect(result.source).toBe(source);
    const event = l.store.events(l.store.byRef(s.ref)!.user_id).find(row => row.id === result.eventId)!;
    expect(event.source).toBe(source);
    expect(event.observed_fp).toBeNull();
  }
});

test("source-column migration preserves legacy accounts, sessions and events", () => {
  const directory = mkdtempSync(join(tmpdir(), "session-lab-migration-"));
  const path = join(directory, "legacy.sqlite");
  let db = openDatabase(path);
  try {
    // Model a database issued by the previous application version.
    db.exec("ALTER TABLE events DROP COLUMN source");
    db.query("INSERT INTO users(id,username,password_hash) VALUES(1,?,?)").run("alice", passwordHash);
    db.query("INSERT INTO sessions VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)").run(
      "legacy-session", hashToken("legacy-disposable-token"), 1, "legacy-csrf", fingerprintA, fingerprintB,
      1000, 2000, 9000, null, "detect", "mismatch", 2000, 10);
    db.query(`INSERT INTO events(id,user_id,session_ref,at,type,outcome,enrolled_fp,observed_fp,duration_ms,reason)
      VALUES(1,1,'legacy-session',2000,'fingerprint_check','mismatch',?,?,10,NULL)`).run(fingerprintA, fingerprintB);
    db.close();
    db = openDatabase(path);
    const store = new Store(db);
    expect(store.user("alice")!.password_hash === passwordHash).toBe(true);
    expect(store.byRef("legacy-session")!.enrolled_fp).toBe(fingerprintA);
    const event = store.events(1)[0];
    expect(event.id).toBe(1);
    expect(event.outcome).toBe("mismatch");
    expect(event.observed_fp).toBe(fingerprintB);
    expect(event.source).toBeNull();
    store.check(store.byRef("legacy-session")!, { fingerprint: fingerprintA, durationMs: 5, reason: null }, "browser");
    expect(store.events(1)[0].source).toBe("browser");
  } finally {
    db.close();
    rmSync(directory, { recursive: true, force: true });
  }
});
