# Aegis v1.1 — Configuration, Security, Parsing & Explainability

## 1. Centralized Configuration (`config.py`)

Copy `.env.example` to `.env` for local overrides (`.env` is gitignored).
Environment variables override `.env`.

- **Offline-ready defaults:** `AEGIS_BIND_HOST=127.0.0.1`, `AEGIS_PORT=5000`,
  `AEGIS_ENGINE_INTERVAL=10`, `AEGIS_SESSION_TTL_SECONDS=1800`,
  `AEGIS_OLLAMA_ENABLED=false`.
- **Host aliases:** `AEGIS_HOST_ALIASES=alias1=canonical,alias2=canonical` maps
  network destination IPs and auth log hostnames to a consistent target identity
  with no hardcoded lab IPs.
- **Live-only settings:** `AEGIS_TARGET_HOST`, `AEGIS_SSH_USER`,
  `AEGIS_SSH_KEY_PATH`, and `AEGIS_SURICATA_LOG_PATH` are validated only when
  live collection is requested.
- **Legacy SSH opt-in:** `AEGIS_SSH_LEGACY_ALGORITHMS=false` by default. Enable
  only against isolated legacy laboratory targets (e.g., Metasploitable 2).

## 2. Authentication Log Parsing (`parser/auth_parser.py`)

- Anchored RFC 3164 (classic) and RFC 3339/ISO 8601 syslog envelope parsing with
  strict process dispatch (`sshd`, `sudo`, `su`).
- Supported formats: SSH password/public-key success and failure (including
  `invalid user`), session open (`NEW_CONNECTION`) and close
  (`SSH_SESSION_CLOSED`), `sudo` (`user` + `target_user` + command metadata), and
  `su` (`Successful su for <target> by <source>`).
- Source IPs validated with `ipaddress.ip_address()` (IPv4 and IPv6).
- `sudo` `COMMAND=` arguments are never scanned for SSH substrings.
- Classic syslog timestamps lack an explicit year and are flagged
  `timestamp_uncertain=True`.
- `AuthLogParser` handles `last message repeated N times` only when prior context
  exists, emitting a single `REPEATED_MESSAGE_SUMMARY` without fabricating
  separate timestamps or events.

## 3. Session Attribution & Provenance (`parser/session_tracker.py`)

- Tracks active SSH sessions per `(canonical_host, username)` with configurable
  TTL expiration (`AEGIS_SESSION_TTL_SECONDS`), termination handling, and
  multiple simultaneous candidates.
- Provenance values (`source_ip_origin`):
  - `observed`: source IP directly recorded on the event.
  - `inferred`: uniquely matched to a single unexpired preceding active session.
  - `unknown`: missing session, expired/terminated session, ambiguous
    simultaneous sessions, or legacy record lacking explicit provenance.
- Ambiguous sessions never guess the latest login and never silently complete
  source-specific correlation rules.
- Does not assume `sudo` PIDs match `sshd` PIDs.

## 4. Security Defaults & Deployment Scope

- **Local-only tool:** Binds to `127.0.0.1` by default; no unrestricted CORS.
  Remote exposure requires external access control and transport security.
- **SSH collector:** `StrictHostKeyChecking=yes`, `BatchMode=yes`, no
  `shell=True`, validated destination/user/path, sanitized errors, optional
  `UserKnownHostsFile`.
- **API hardening:** Strict incident ID regex, bounded `limit`/`offset`
  pagination (`limit` 1..500), raw log strings omitted from summary endpoints,
  `Cache-Control: no-store` on `/api/*`, `X-Content-Type-Options: nosniff`,
  `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and same-origin CSP.
- **Dashboard:** Safe DOM construction with `textContent` and explicit event
  listeners (no `innerHTML`, no inline handlers, no external Tailwind CDN).
  Local stylesheet served from `/static/dashboard.css`.
- `flask-cors` was removed from `requirements.txt` after removing wildcard CORS.

## 5. Structured Explainability & Deterministic Narration

- `engine/explainability.py` builds the authoritative `explanation` object from
  correlated evidence: `rule_id`, `rule_name`, `severity`, `context`,
  `required_conditions`, `matched_conditions` (required vs observed counts,
  `first_seen`, `last_seen`, `event_ids`), `timeline`, `source_addresses`,
  `target_host`, `accounts`, `target_accounts`, `attribution`,
  `equal_timestamp_groups`, `rationale`, and `limitations`.
- Legacy records lacking `source_ip_origin` are reported as `unknown`.
- `narrator/deterministic.py` produces deterministic offline `summary`,
  `narrative`, `rationale`, `limitations`, and `narrative_source="deterministic"`
  for all five rules with no Ollama/network dependency and safe fallback on error.
- Narratives avoid unsupported claims of malicious intent, compromise,
  exploitation, credential theft, exfiltration, or confirmed privilege escalation.

## 6. Known Limitations

- Single-process `threading.RLock` synchronization only (JSON storage; SQLite
  deferred to v2.0).
- Suricata remains on `fast.log`, and neither collector keeps persistent
  checkpoints: both start at the end of the file (`start_at_end=True` and
  `tail -n 0 -F`), so existing lines are not replayed and events generated while
  stopped or disconnected can be missed. `-F` improves remote log-rotation
  handling without guaranteeing zero data loss. EVE JSON, durable checkpoints,
  and missed-event recovery are deferred to v2.0.
- Classic `auth.log` timestamps have 1-second resolution and omit the year.
- Browser-level automated rendering verification was not executed in this
  environment; security relies on static inspection and Flask test client tests.
- Complete v1.1 release (offline `--demo` mode, GitHub Actions, full README
  refresh, and release tag) is scheduled for the next batch.
