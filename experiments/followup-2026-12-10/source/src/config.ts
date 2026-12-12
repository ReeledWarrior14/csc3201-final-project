export type Mode = "baseline" | "detect";
export interface Config {
  origin: string;
  host: string;
  port: number;
  secure: boolean;
  mode: Mode;
  sessionMs: number;
  dbPath: string;
  cert?: string;
  key?: string;
}

export function readConfig(env = process.env): Config {
  const url = new URL(env.APP_ORIGIN ?? "http://127.0.0.1:3000");
  const host = env.BIND_HOST ?? "127.0.0.1";
  const mode = env.MONITORING_MODE ?? "detect";
  const hours = Number(env.SESSION_HOURS ?? "8");
  if (!["http:", "https:"].includes(url.protocol) || url.username || url.password ||
      url.pathname !== "/" || url.search || url.hash) throw new Error("APP_ORIGIN must be an HTTP(S) origin only.");
  if (mode !== "baseline" && mode !== "detect") throw new Error("MONITORING_MODE must be baseline or detect.");
  if (!Number.isFinite(hours) || hours <= 0 || hours > 168) throw new Error("SESSION_HOURS must be in (0, 168].");
  const secure = url.protocol === "https:";
  const loopback = (value: string) => ["127.0.0.1", "localhost", "::1", "[::1]"].includes(value);
  if (!secure && (!loopback(host) || !loopback(url.hostname))) throw new Error("HTTP is permitted only on loopback. Use HTTPS for LAN access.");
  if (secure && (!env.TLS_CERT || !env.TLS_KEY)) throw new Error("HTTPS requires TLS_CERT and TLS_KEY for direct TLS.");
  return {
    origin: url.origin, host, port: Number(url.port || (secure ? 443 : 80)), secure,
    mode, sessionMs: hours * 3_600_000, dbPath: env.DB_PATH ?? "data/lab.sqlite",
    cert: env.TLS_CERT, key: env.TLS_KEY,
  };
}
