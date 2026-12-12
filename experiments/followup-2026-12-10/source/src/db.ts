import { Database } from "bun:sqlite";
import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import type { Mode } from "./config";
import { compare, type Observation, type CheckStatus, type CheckSource } from "./security";

export interface User { id: number; username: string; password_hash: string }
export interface Session {
  ref: string; token_hash: string; user_id: number; csrf_token: string;
  enrolled_fp: string | null; last_fp: string | null;
  created_at: number; last_activity: number; expires_at: number; revoked_at: number | null;
  mode: Mode; last_status: CheckStatus | "not_checked"; checked_at: number | null; duration_ms: number | null;
}
export interface SecurityEvent {
  id: number; session_ref: string; at: number; type: string; outcome: string; mode: Mode;
  enrolled_fp: string | null; observed_fp: string | null; duration_ms: number | null; reason: string | null; source: CheckSource | null;
}

export function openDatabase(path: string) {
  if (path !== ":memory:") mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  const db = new Database(path, { create: true, strict: true });
  db.exec(`PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL;
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS sessions (
      ref TEXT PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE, user_id INTEGER NOT NULL REFERENCES users(id),
      csrf_token TEXT NOT NULL, enrolled_fp TEXT, last_fp TEXT,
      created_at INTEGER NOT NULL, last_activity INTEGER NOT NULL, expires_at INTEGER NOT NULL,
      revoked_at INTEGER, mode TEXT NOT NULL CHECK(mode IN ('baseline','detect')),
      last_status TEXT NOT NULL, checked_at INTEGER, duration_ms INTEGER
    );
    CREATE TABLE IF NOT EXISTS events (
      id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id),
      session_ref TEXT NOT NULL REFERENCES sessions(ref), at INTEGER NOT NULL,
      type TEXT NOT NULL, outcome TEXT NOT NULL, enrolled_fp TEXT, observed_fp TEXT,
      duration_ms INTEGER, reason TEXT, source TEXT
    );
    CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id);
    CREATE INDEX IF NOT EXISTS events_user ON events(user_id, id);
  `);
  // Preserve existing accounts, sessions, and experiment logs on upgrade.
  const columns = db.query<{ name: string }, []>("PRAGMA table_info(events)").all();
  if (!columns.some(column => column.name === "source")) db.exec("ALTER TABLE events ADD COLUMN source TEXT");
  return db;
}

export class Store {
  constructor(readonly db: Database) {}
  user(username: string) { return this.db.query<User, [string]>("SELECT * FROM users WHERE username = ?").get(username); }
  username(id: number) { return this.db.query<{ username: string }, [number]>("SELECT username FROM users WHERE id = ?").get(id)!.username; }
  session(tokenHash: string) {
    return this.db.query<Session, [string]>("SELECT * FROM sessions WHERE token_hash = ?").get(tokenHash);
  }
  byRef(ref: string) { return this.db.query<Session, [string]>("SELECT * FROM sessions WHERE ref = ?").get(ref); }
  event(s: Session, type: string, outcome: string, obs?: Observation, source: CheckSource | null = null) {
    const result = this.db.query(`INSERT INTO events(user_id,session_ref,at,type,outcome,enrolled_fp,observed_fp,duration_ms,reason,source)
      VALUES(?,?,?,?,?,?,?,?,?,?)`).run(s.user_id, s.ref, Date.now(), type, outcome, s.enrolled_fp,
        obs?.fingerprint ?? null, obs?.durationMs ?? null, obs?.reason ?? null, source);
    return Number(result.lastInsertRowid);
  }
  create(s: Session, obs: Observation) {
    this.db.transaction(() => {
      this.db.query(`INSERT INTO sessions VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(
        s.ref, s.token_hash, s.user_id, s.csrf_token, s.enrolled_fp, s.last_fp,
        s.created_at, s.last_activity, s.expires_at, s.revoked_at, s.mode, s.last_status,
        s.checked_at, s.duration_ms);
      this.event(s, "login", s.mode === "baseline" ? "disabled" : s.enrolled_fp ? "enrolled" : "unenrolled", obs);
    })();
  }
  touch(s: Session) { this.db.query("UPDATE sessions SET last_activity = ? WHERE ref = ?").run(Date.now(), s.ref); }
  check(s: Session, obs: Observation, source: CheckSource = "unspecified") {
    const outcome = compare(s.mode, s.enrolled_fp, obs.fingerprint);
    const checkedAt = Date.now();
    const eventId = this.db.transaction(() => {
      this.db.query("UPDATE sessions SET last_fp=?,last_status=?,checked_at=?,duration_ms=? WHERE ref=?")
        .run(obs.fingerprint, outcome, checkedAt, obs.durationMs, s.ref);
      return this.event(s, "fingerprint_check", outcome, obs, source);
    })();
    return { status: outcome, enrolled: s.enrolled_fp, observed: obs.fingerprint, checkedAt, durationMs: obs.durationMs, reason: obs.reason, source, eventId };
  }
  revoke(s: Session, type: "logout" | "manual_revocation") {
    this.db.transaction(() => {
      const result = this.db.query("UPDATE sessions SET revoked_at=? WHERE ref=? AND revoked_at IS NULL").run(Date.now(), s.ref);
      if (result.changes) this.event(s, type, "revoked");
    })();
  }
  sessions(userId: number) {
    // Never select credential material for a UI/API projection.
    return this.db.query<Pick<Session, "ref" | "created_at" | "last_activity" | "expires_at" | "revoked_at" | "mode" | "last_status">, [number]>(
      `SELECT ref,created_at,last_activity,expires_at,revoked_at,mode,last_status FROM sessions WHERE user_id=? ORDER BY created_at DESC`
    ).all(userId);
  }
  events(userId: number, limit = 100) {
    return this.db.query<SecurityEvent, [number, number]>(
      `SELECT e.id,e.session_ref,e.at,e.type,e.outcome,e.enrolled_fp,e.observed_fp,e.duration_ms,e.reason,e.source,s.mode
       FROM events e JOIN sessions s ON s.ref=e.session_ref WHERE e.user_id=? ORDER BY e.id DESC LIMIT ?`
    ).all(userId, limit);
  }
}
