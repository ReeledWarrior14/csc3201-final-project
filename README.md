# Browser Fingerprinting for Web Session Security

An experimental web application for evaluating browser fingerprints as an
additional signal for detecting session reuse. Built with Bun, TypeScript,
SQLite, plain HTML, and locally bundled FingerprintJS.

## Features

- Login, logout, and expiring server-side sessions.
- Session fingerprint enrollment and checks, with visible security events.
- Baseline and detection modes, individual session revocation, and CSV export.
- A Testing page for actual browser checks and labeled synthetic reports.

Detection mode records mismatches without blocking access. Enrollment remains
fixed for the session; unavailable collection is reported explicitly.

## Local setup

Requires Bun 1.3.11 or newer.

```sh
bun install --frozen-lockfile
bun run build
bun run seed
bun start
```

Open http://127.0.0.1:3000/login. Seeding creates `alice` and `bob` and prints
random passwords once. Existing accounts are preserved on subsequent seed runs.

The default mode is `detect`. To run the conventional-session baseline:

```sh
MONITORING_MODE=baseline bun start
```

Restart the server and log in again when switching conditions. Existing sessions
retain their login-time mode. Configuration defaults are in [.env.example](.env.example).
HTTP is restricted to loopback; network testing requires HTTPS.

To clear local accounts, sessions, and events, stop the server and run
`bun run seed --reset`. Preserve any required event exports first.

## Experiment data

| Dataset | Observations | Scenarios |
|---|---:|---|
| [Core experiments](experiments/core-2026-12-07/) | 48 | Stability, browser comparison, session reuse, independent sessions |
| [Follow-up experiments](experiments/followup-2026-12-10/) | 42 | Persistent-profile restarts, missing/replayed reports, manual revocation |

Each dataset contains results, event exports, protocol and environment metadata,
source snapshots, summaries, and a SHA-256 manifest. Databases and credentials
are excluded. A [blank results template](docs/results-template.csv) is provided
for additional trials.

## Limitations

The recorded experiments used two headless browsers on one WSL2 host. Repeated
observations are not independent users or devices. Legitimate Firefox restarts
produced mismatch alerts in the tested environment; the cause was not established.

Fingerprints are client-supplied and can be spoofed or omitted. Checks run only
where JavaScript executes and reports. Same-page checks can reuse collected
components, so their stability and timing should be analyzed separately from
reloads and restarts. A match does not establish device identity or prevent
session hijacking.

## Checks

```sh
bun run typecheck
bun test
```
