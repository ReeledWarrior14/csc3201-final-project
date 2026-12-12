import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";

export const randomToken = () => randomBytes(32).toString("base64url");
export const hashToken = (token: string) => createHash("sha256").update(token).digest("hex");
export function equal(a: string, b: string) {
  const left = Buffer.from(a);
  const right = Buffer.from(b);
  return left.length === right.length && timingSafeEqual(left, right);
}

export function cookieValue(request: Request, name: string): string {
  return (request.headers.get("cookie") ?? "").split(";").map(part => part.trim())
    .find(part => part.startsWith(name + "="))?.slice(name.length + 1) ?? "";
}

export function cookie(name: string, value: string, secure: boolean, seconds: number) {
  return `${name}=${value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${seconds}${secure ? "; Secure" : ""}`;
}

// Signed pre-authentication challenge protects login before a session exists.
// Kept separate from the authenticated session's synchronizer token.
export function loginChallenges() {
  const secret = randomBytes(32);
  const sign = (value: string) => createHmac("sha256", secret).update(value).digest("base64url");
  return {
    create() {
      const token = randomToken();
      const payload = `${token}.${Date.now()}`;
      return { token, signed: `${payload}.${sign(payload)}` };
    },
    verify(signed: string, token: string) {
      const parts = signed.split(".");
      if (parts.length !== 3 || !/^[A-Za-z0-9_-]{43}$/.test(token)) return false;
      const [nonce, time, signature] = parts;
      const age = Date.now() - Number(time);
      return Number.isFinite(age) && age >= 0 && age <= 600_000 &&
        equal(token, nonce) && equal(signature, sign(`${nonce}.${time}`));
    },
  };
}

export type CheckStatus = "match" | "mismatch" | "unavailable" | "unenrolled" | "disabled";
export type CheckSource = "browser" | "simulated_different" | "simulated_missing" | "simulated_replay" | "unspecified";
export function checkSource(value: unknown): CheckSource {
  return ["browser", "simulated_different", "simulated_missing", "simulated_replay"].includes(value as string)
    ? value as CheckSource : "unspecified";
}
export interface Observation { fingerprint: string | null; durationMs: number | null; reason: string | null }

export function observation(body: Record<string, unknown>): Observation {
  // FingerprintJS v5 visitorId is a 128-bit hexadecimal identifier. Missing and
  // malformed data are unavailable observations, never mismatches or matches.
  const fingerprint = typeof body.fingerprint === "string" && /^[0-9a-f]{32}$/.test(body.fingerprint)
    ? body.fingerprint : null;
  const durationMs = typeof body.durationMs === "number" && Number.isFinite(body.durationMs) &&
    body.durationMs >= 0 && body.durationMs <= 60_000 ? Math.round(body.durationMs) : null;
  const allowed = ["timeout", "collection_failed", "javascript_unavailable", "bundle_unavailable"];
  const reason = fingerprint ? null : typeof body.reason === "string" && allowed.includes(body.reason)
    ? body.reason : body.fingerprint == null || body.fingerprint === "" ? "missing" : "malformed";
  return { fingerprint, durationMs, reason };
}

export function compare(mode: string, enrolled: string | null, observed: string | null): CheckStatus {
  if (mode === "baseline") return "disabled";
  if (!enrolled) return "unenrolled";
  if (!observed) return "unavailable";
  return equal(enrolled, observed) ? "match" : "mismatch";
}
