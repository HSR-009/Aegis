# Changelog

## v1.1.1 — Maintenance patch

Narrowly scoped maintenance and regression patch addressing an SSH failed-login
username parsing blind spot, remote log rotation handling, and collector restart
documentation.

### Fixed
- `parser/auth_parser.py`: preserved untrusted attempted usernames on
  `SSH_FAILED_LOGIN` (including symbols such as `@`, `# Changelog

## v1.1.1 — Maintenance patch

Narrowly scoped maintenance and regression patch addressing an SSH failed-login
username parsing blind spot, remote log rotation handling, and collector restart
documentation.

### Fixed
- `parser/auth_parser.py`: preserved untrusted attempted usernames on
  `SSH_FAILED_LOGIN` (, `+`, and spaces) while locating the
  rightmost peer-field separator and validating the source IP and port.
  Strict username validation remains unchanged for `SSH_SUCCESS_LOGIN`,
  `NEW_CONNECTION`, `SSH_SESSION_CLOSED`, `SUDO_EXECUTION`, and `USER_SWITCH`.
- `parser/auth_parser.py`: escaped ASCII/C1/Unicode control characters in
  failed-login attempted usernames without lowercasing or silent truncation, and
  omitted excessively long usernames (>256 chars) safely with length and SHA-256
  metadata. Preserved multiline, unrelated-process, and malformed-envelope
  injection rejections.
- `api/app.py`: escaped control characters across event summaries, incident
  summaries, detail views, explanations, metadata strings, and log excerpts
  while preserving existing redaction behavior.
- `parser/remote_log_reader.py`: changed remote SSH tail command from
  `tail -n 0 -f` to `tail -n 0 -F` so collection follows the filename across
  rotation while keeping `StrictHostKeyChecking=yes`, `BatchMode=yes`, quoting,
  and `shell=False` intact. (`-F` does not guarantee zero data loss during
  rotation, disconnects, or downtime.)

### Documentation
- Corrected `README.md`, `docs/architecture.md`, `docs/storage.md`, and
  `docs/security_and_explainability.md` to accurately state that live
  collectors start at the end of logs with no persistent checkpoints, do not
  automatically replay existing lines, and may miss events while stopped or
  disconnected.
- Updated `.gitignore` to ignore `.venv-v11/` (and variants) and temporary ZIP
  archives.

### Tests
- Added `tests/automated/test_v111_regressions.py` covering unusual usernames,
  spaces, embedded fake accepted-login text, terminal peer validation,
  standalone `Invalid user` lines, control-character escaping, oversized
  usernames, injection rejections, strict privileged-event validation, and
  end-to-end storage/correlation/narration/API tracing.
- Extended `tests/automated/test_config_and_collectors.py` to verify
  `tail -n 0 -F -- ` and remote path quoting.

### Validation
- 166 automated tests passed; [hosted CI](https://github.com/HSR-009/Aegis/actions/runs/53123763564) passed on Windows and Ubuntu for maintenance code commit `4e173ec`.
- The offline demo continued to produce 48 normalized events, 6 visible incidents and 2 suppressed incidents.
- No fresh live Kali Linux validation has been performed for `v1.1.1`. Historical
  `v1.1` live validation results remain preserved below.

## v1.1

Validated release scope: explainable security incident reconstruction.

### Added
- Deterministic SHA-256 event IDs (`evt_<16 hex>`) and incident IDs
  (`inc_<16 hex>`) in `engine/identity.py` with reproducible legacy fallbacks.
- Incident lifecycle management (`engine/incident_lifecycle.py`): `open`/`closed`
  state, immutable `window_deadline`, separate `initial_event_ids` and
  `supporting_event_ids`, `observed_event_counts` vs `required_event_counts`,
  injectable `reference_time`, deterministic late-event policy, and
  full-containment `recon_only` overlap suppression.
- Thread-safe atomic JSON storage helper (`engine/json_storage.py`) using
  per-path `threading.RLock`, temp-file + `fsync()` + `os.replace()`, failure
  cleanup, and explicit `CorruptedStorageError`.
- Lightweight centralized configuration (`config.py`, `.env.example`) with
  `127.0.0.1:5000` default, configurable `AEGIS_HOST_ALIASES`, offline init,
  and `AEGIS_OLLAMA_ENABLED=false`.
- Structured incident explainability (`engine/explainability.py`) and
  deterministic offline narrative generation (`narrator/deterministic.py`) for
  all five rules.
- Reproducible isolated offline demonstration (`python main.py --demo`) with
  RFC 5737 synthetic fixtures (`demo/fixtures/`) and expected-results manifest.
- Aegis Obsidian dashboard visual refinement, local vector shield mark
  (`dashboard/static/aegis-mark.svg`), local stylesheet, and six-section
  accessible incident investigation modal.
- GitHub Actions workflow (`.github/workflows/tests.yml`) targeting Ubuntu and
  Windows on Python 3.13.
- Documentation: `docs/correlation_semantics.md`, `docs/storage.md`,
  `docs/security_and_explainability.md`, `docs/offline_demo.md`,
  `docs/engineering_case_study.md`, and `docs/live_lab_validation.md`.

### Changed
- `engine/chain_rules.py`: explicit `any_of` semantics across all three
  reconnaissance rules, concise neutral display names, host/account/IP flags.
- `engine/reconstruction_engine.py`: pure correlation with strict `>` ordering
  between consecutive stages, equal timestamps allowed within a stage only,
  `all_of`/`any_of` full `min_count`, no lookahead or event reuse, multiple
  independent matches, and removal of internal `add_incident()` double-save.
- `parser/auth_parser.py`: anchored RFC 3164/ISO syslog parsing, strict process
  dispatch, IPv4/IPv6 validation, password/publickey/`invalid user`/session
  close/`sudo` target/repeated-message handling, `timestamp_uncertain`.
- `parser/suricata_parser.py`: preserved microsecond precision, IP validation,
  and `source_ip_origin="observed"`.
- `parser/session_tracker.py`: host/user-scoped sessions, TTL expiry, PID-aware
  closure, deterministic session IDs, and explicit `session_attribution`
  (`direct`, `unique_session`, `ambiguous_same_ip`, `ambiguous_multi_ip`, `none`).
- `parser/remote_log_reader.py`: `StrictHostKeyChecking=yes`, `BatchMode=yes`,
  no `shell=True`, validated destination/path, sanitized errors, explicit legacy
  algorithm opt-in.
- `api/app.py`: removed wildcard CORS and `flask-cors`, added `CollectorHealth`,
  strict ID/pagination validation, sensitive metadata/excerpt redaction,
  same-origin CSP, security headers, and `Cache-Control: no-store`.
- `dashboard/static/dashboard.js`: safe DOM rendering with zero `innerHTML` or
  inline handlers, focus trap, Escape handling, and focus restoration.
- Guarded legacy manual scripts under `tests/` and `narrator/` behind
  `if __name__ == "__main__":`.

### Validation
- Final engineering suite: 113 tests reported passing; hosted Ubuntu and Windows
  CI [passed](https://github.com/HSR-009/Aegis/actions/runs/53001033267) at validated code commit `d217139`.
- Guided live validator checks interface, collector health, clock alignment and
  host aliases before the run; it reports only fresh evidence and supports a
  credential-free report.
- On 31 December 2026, the isolated Kali / Metasploitable 2 live run verified
  all five detection rules. See [live results and screenshots](docs/live_lab_results.md).
- Corrected the laboratory interface and VM clock mismatch without changing
  rule thresholds or correlation windows.

### Known Limitations
- In-process `threading.RLock` only (JSON storage; SQLite deferred to v2.0).
- Suricata input remains `fast.log` (EVE JSON and checkpoints deferred to v2.0).
- Asynchronous Ollama worker remains deferred to v2.0.
- Live coverage is limited to the controlled Kali Linux / Metasploitable 2 lab;
  these results do not establish production readiness or detection accuracy.

### Completed Validation Checklist
- [x] Windows automated pytest suite passing
- [x] Offline demonstration verified on Windows
- [x] Documentation and case study completed
- [x] Hosted GitHub Actions workflow passed on Windows and Ubuntu
- [x] Live Kali Linux + Metasploitable 2 validation (5/5 expected rules)
- [x] Actual live screenshots and results documented
- [x] Release documentation and screenshot evidence reviewed
