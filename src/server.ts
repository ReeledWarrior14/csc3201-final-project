import { readConfig } from "./config";
import { openDatabase, Store } from "./db";
import { createApp } from "./app";

process.umask(0o077);
const config = readConfig();
if (!await Bun.file("public/app.js").exists()) throw new Error("Missing browser bundle. Run bun run build first.");
const db = openDatabase(config.dbPath);
if (!db.query("SELECT id FROM users LIMIT 1").get()) throw new Error("No test accounts. Run bun run seed first.");
const server = Bun.serve({
  hostname: config.host, port: config.port, development: false, maxRequestBodySize: 8192,
  fetch: createApp(new Store(db), config),
  ...(config.secure ? { tls: { cert: Bun.file(config.cert!), key: Bun.file(config.key!) } } : {}),
});
console.log(`Session security lab: ${config.origin} · new sessions: ${config.mode}`);
const stop = () => { server.stop(true); db.close(); process.exit(0); };
process.on("SIGINT", stop);
process.on("SIGTERM", stop);
