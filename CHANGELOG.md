# Changelog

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

### Maintenance follow-up

- Preserve failed SSH authentication evidence for unusual attempted usernames
  without weakening successful-login or privileged-session validation. Validate
  the peer IP and port, escape control characters in displayed evidence, and
  retain oversized attempts without inventing an account identity.
- Improve remote authentication log rotation handling with `tail -n 0 -F`,
  retaining host-key verification and existing SSH security options.
- Correct collector restart documentation: both live collectors start at the
  end of their logs and may miss events raised during downtime or disconnects.
  Durable ingestion checkpoints remain future work.
- Ignore local development virtual environments and review ZIP archives.
- Expanded regression coverage: **166 automated tests passed**, and the
  offline demo still returns 48 normalized events, 6 visible incidents and
  2 suppressed incidents. [Windows and Ubuntu CI passed](https://github.com/HSR-009/Aegis/actions/runs/53123763564)
  on maintenance code commit `4e173ec`.
- No fresh live Kali/Metasploitable 2 validation is claimed for the maintenance
  changes. The original live validation results above are preserved.
