import { randomUUID } from "node:crypto";
import type { Config } from "./config";
import { Store, type Session } from "./db";
import { checkSource, cookie, cookieValue, equal, hashToken, loginChallenges, observation, randomToken } from "./security";
import { dashboard, loginPage, testingPage } from "./views";

class HttpError extends Error {
  constructor(readonly status: number, message: string) { super(message); }
}
const redirect = (location: string) => new Response(null, { status: 303, headers: { location } });

export function createApp(store: Store, config: Config) {
  const challenges = loginChallenges();
  const sessionCookie = config.secure ? "__Host-lab_session" : "lab_session";
  const loginCookie = config.secure ? "__Host-lab_login_csrf" : "lab_login_csrf";
  const dummyHash = Bun.password.hashSync(randomToken(), { algorithm: "argon2id" });
  // Modest global throttling is sufficient for a local experiment server. No IP
  // headers are trusted. This is deliberately not a production login service.
  let attemptWindow = Date.now();
  let attempts = 0;

  function requireSession(req: Request) {
    const raw = cookieValue(req, sessionCookie);
    const s = /^[A-Za-z0-9_-]{43}$/.test(raw) ? store.session(hashToken(raw)) : null;
    if (!s || s.revoked_at != null || s.expires_at <= Date.now()) throw new HttpError(401, "Session invalid, expired, or revoked. Log in again.");
    store.touch(s);
    s.last_activity = Date.now();
    return s;
  }
  function isOrigin(req: Request) {
    if (req.headers.get("origin") !== config.origin) throw new HttpError(403, "Same-origin request required.");
  }
  function requireCsrf(req: Request, body: Record<string, unknown>, s: Session) {
    isOrigin(req);
    const token = req.headers.get("x-csrf-token") ?? body.csrf;
    if (typeof token !== "string" || !equal(token, s.csrf_token)) throw new HttpError(403, "Invalid CSRF token.");
  }
  async function readBody(req: Request): Promise<Record<string, unknown>> {
    // Also enforced by Bun's HTTP server, with this bound for test/direct callers.
    if (Number(req.headers.get("content-length")) > 8192) throw new HttpError(413, "Request too large.");
    const text = await req.text();
    if (text.length > 8192) throw new HttpError(413, "Request too large.");
    const type = req.headers.get("content-type")?.split(";")[0];
    try {
      if (type === "application/json") {
        const data: unknown = JSON.parse(text);
        if (!data || typeof data !== "object" || Array.isArray(data)) throw new Error();
        return data as Record<string, unknown>;
      }
      if (type === "application/x-www-form-urlencoded") return Object.fromEntries(new URLSearchParams(text));
    } catch { throw new HttpError(400, "Malformed request body."); }
    throw new HttpError(415, "Use JSON or URL-encoded form data.");
  }
  function renderLogin(error = "", status = 200) {
    const challenge = challenges.create();
    return new Response(loginPage(challenge.token, config.mode, error), {
      status, headers: { "content-type": "text/html; charset=utf-8", "set-cookie": cookie(loginCookie, challenge.signed, config.secure, 600) },
    });
  }

  async function route(req: Request): Promise<Response> {
    const url = new URL(req.url);
    if (url.origin !== config.origin) throw new HttpError(400, "Unexpected request host or protocol.");
    const path = url.pathname;
    if (req.method === "GET" && path.startsWith("/static/")) {
      const files: Record<string, [string, string]> = {
        "/static/app.js": ["public/app.js", "text/javascript; charset=utf-8"],
        "/static/style.css": ["public/style.css", "text/css; charset=utf-8"],
      };
      const file = files[path];
      if (!file || !await Bun.file(file[0]).exists()) throw new HttpError(404, "Asset missing. Run bun run build.");
      return new Response(Bun.file(file[0]), { headers: { "content-type": file[1] } });
    }
    if (req.method === "GET" && path === "/") return redirect("/dashboard");
    if (req.method === "GET" && path === "/login") return renderLogin();
    if (req.method === "POST" && path === "/login") {
      isOrigin(req);
      const body = await readBody(req);
      if (typeof body.csrf !== "string" || !challenges.verify(cookieValue(req, loginCookie), body.csrf))
        throw new HttpError(403, "Invalid login CSRF token. Reload /login.");
      if (Date.now() - attemptWindow >= 60_000) { attempts = 0; attemptWindow = Date.now(); }
      if (++attempts > 30) throw new HttpError(429, "Too many login attempts. Wait a minute.");
      if (typeof body.username !== "string" || body.username.length > 80 ||
          typeof body.password !== "string" || !body.password || body.password.length > 256) return renderLogin("Invalid credentials.", 401);
      const user = store.user(body.username);
      const verified = await Bun.password.verify(body.password, user?.password_hash ?? dummyHash);
      if (!user || !verified) return renderLogin("Invalid credentials.", 401);
      const raw = randomToken();
      const enrollmentBody = { ...body, durationMs: typeof body.durationMs === "string" && body.durationMs !== "" ? Number(body.durationMs) : body.durationMs };
      const obs = config.mode === "detect" ? observation(enrollmentBody) : { fingerprint: null, durationMs: null, reason: null };
      const now = Date.now();
      const s: Session = {
        ref: randomUUID(), token_hash: hashToken(raw), user_id: user.id, csrf_token: randomToken(),
        enrolled_fp: obs.fingerprint, last_fp: obs.fingerprint, created_at: now, last_activity: now,
        expires_at: now + config.sessionMs, revoked_at: null, mode: config.mode,
        last_status: config.mode === "baseline" ? "disabled" : obs.fingerprint ? "not_checked" : "unenrolled",
        checked_at: null, duration_ms: obs.durationMs,
      };
      // A new session is always issued; an existing bearer token is never adopted.
      store.create(s, obs);
      const response = redirect("/dashboard");
      response.headers.append("set-cookie", cookie(sessionCookie, raw, config.secure, Math.floor(config.sessionMs / 1000)));
      response.headers.append("set-cookie", cookie(loginCookie, "", config.secure, 0));
      return response;
    }
    if (req.method === "GET" && (path === "/dashboard" || path === "/testing")) {
      const s = requireSession(req);
      return new Response(path === "/testing" ? testingPage(store, s) : dashboard(store, s), { headers: { "content-type": "text/html; charset=utf-8" } });
    }
    if (req.method === "GET" && path === "/api/sessions") {
      const s = requireSession(req);
      return Response.json({ current: s.ref, sessions: store.sessions(s.user_id) });
    }
    if (req.method === "GET" && path === "/api/events") {
      const s = requireSession(req);
      return Response.json({ events: store.events(s.user_id) });
    }
    if (req.method === "GET" && path === "/api/events/export.csv") {
      const s = requireSession(req);
      const columns = ["id", "session_ref", "mode", "at", "type", "outcome", "source", "enrolled_fp", "observed_fp", "duration_ms", "reason"] as const;
      const rows = store.events(s.user_id, -1).reverse();
      const quote = (value: unknown) => `"${String(value ?? "").replaceAll('"', '""')}"`;
      const csv = [columns.join(","), ...rows.map(row => columns.map(key => quote(key === "at" ? new Date(row.at).toISOString() : row[key])).join(","))].join("\r\n") + "\r\n";
      return new Response(csv, { headers: { "content-type": "text/csv; charset=utf-8", "content-disposition": 'attachment; filename="security-events.csv"' } });
    }
    if (req.method === "POST" && (path === "/logout" || path === "/api/fingerprint/check" || /^\/api\/sessions\/[^/]+\/revoke$/.test(path))) {
      requireSession(req);
      const body = await readBody(req);
      const s = requireSession(req);
      requireCsrf(req, body, s);
      if (path === "/api/fingerprint/check") {
        const source = checkSource(body.source);
        const obs = s.mode === "detect" ? observation(body) : { fingerprint: null, durationMs: null, reason: null };
        // Simulation labels are client-reported metadata, never authentication
        // evidence. Synthetic timings must not be mixed with measured collection.
        if (source.startsWith("simulated_")) obs.durationMs = null;
        return Response.json(store.check(s, obs, source));
      }
      if (path === "/logout") store.revoke(s, "logout");
      else {
        const ref = path.split("/")[3];
        const target = store.byRef(ref);
        if (!target || target.user_id !== s.user_id) throw new HttpError(404, "Session not found.");
        store.revoke(target, "manual_revocation");
        if (target.ref !== s.ref) return redirect("/dashboard");
      }
      const response = redirect("/login");
      response.headers.append("set-cookie", cookie(sessionCookie, "", config.secure, 0));
      return response;
    }
    throw new HttpError(404, "Not found.");
  }

  return async (req: Request) => {
    let response: Response;
    try { response = await route(req); }
    catch (error) {
      const status = error instanceof HttpError ? error.status : 500;
      // Never print request objects, body data, tokens, or cookie headers.
      if (status === 500) console.error("Internal request error; request data omitted.");
      if (status === 401 && req.method === "GET" && ["/dashboard", "/testing"].includes(new URL(req.url).pathname)) response = redirect("/login");
      else response = Response.json({ error: status === 500 ? "Internal server error." : (error as Error).message }, { status });
    }
    response.headers.set("cache-control", "no-store");
    response.headers.set("content-security-policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; font-src 'self'; frame-src 'self' about:; frame-ancestors 'none'; form-action 'self'; base-uri 'none'");
    response.headers.set("x-content-type-options", "nosniff");
    // Chrome sends Origin:null for native form POSTs under no-referrer. Preserve
    // same-origin form origins so strict CSRF origin validation remains usable.
    response.headers.set("referrer-policy", "same-origin");
    response.headers.set("x-frame-options", "DENY");
    if (config.secure) response.headers.set("strict-transport-security", "max-age=86400");
    return response;
  };
}
