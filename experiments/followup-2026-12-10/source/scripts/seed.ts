import { openDatabase } from "../src/db";
import { randomToken } from "../src/security";

// Private files by default, including SQLite sidecars and generated credentials.
process.umask(0o077);
const db = openDatabase(process.env.DB_PATH ?? "data/lab.sqlite");
if (process.argv.includes("--reset")) {
  db.transaction(() => { db.exec("DELETE FROM events; DELETE FROM sessions; DELETE FROM users;"); })();
  db.exec("PRAGMA wal_checkpoint(TRUNCATE); VACUUM;");
  console.log("Local accounts, sessions, and security events reset.");
}
for (const username of ["alice", "bob"]) {
  if (db.query("SELECT id FROM users WHERE username=?").get(username)) {
    console.log(`${username}: already exists (password unchanged)`);
    continue;
  }
  const password = process.env.DEMO_PASSWORD || randomToken().slice(0, 20);
  if (password.length < 12 || password.length > 256) throw new Error("DEMO_PASSWORD must be 12–256 characters.");
  const hash = await Bun.password.hash(password, { algorithm: "argon2id" });
  db.query("INSERT INTO users(username,password_hash) VALUES(?,?)").run(username, hash);
  console.log(`${username}: ${password}`);
}
db.close();
