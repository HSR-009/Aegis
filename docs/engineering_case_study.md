# Engineering Case Study: Remediating Aegis v1.0 → v1.1

This case study documents concrete defects found in the Phase 0 audit of Aegis
baseline commit `b9f7ce7bc118d4bf4042d6d4caef9cb76821d321` and how v1.1 addressed
them with verifiable regression tests.

## 1. Original Incident Reconstruction Problems

Static inspection of the original `engine/reconstruction_engine.py`,
`engine/incident_store.py`, `parser/`, and `dashboard/` revealed several
interacting engineering defects:

1. **Unordered lookahead matching:** The original `any_order` block scanned
   `events_for_key[start_idx:]` across the entire window rather than completing
   the stage chronologically before evaluating subsequent stages. Future
   reconnaissance events could satisfy an earlier recon stage, `any_order`
   actually implemented `all_of` semantics, and a `break` capped each matched
   requirement at 1 event regardless of `min_count`.
2. **First-match-only correlation:** `match_chain()` returned on the first
   complete match per `(chain, key)`, silently dropping subsequent independent
   sequences from the same source IP or user.
3. **Random IDs and double persistence:** `build_incident()` assigned a random
   `uuid4()` on every cycle, `run_engine()` called `add_incident()` internally,
   and `main.py` called `add_incident()` a second time. Growing incidents could
   not preserve identity, and closed incidents were not tracked.
4. **Unscoped session attribution:** `SessionTracker` keyed sessions solely by
   username, overwrote the latest IP with no expiry or logout handling, and
   mutated `event.source_ip` without marking it inferred. Multiple simultaneous
   sessions (even from the same IP) were conflated.
5. **Non-atomic JSON storage:** Both `event_store.py` and `incident_store.py`
   performed unsynchronized in-place writes, and `event_store.py` silently reset
   `events = []` on `JSONDecodeError`.
6. **Blocking LLM narration & factual drift:** `incident_store.add_incident()`
   synchronously called Ollama (`timeout=600`), blocking persistence. Recorded
   outputs in `data/sample_incidents.json` contained factual errors (e.g.,
   reporting "three" failed logins when 5 occurred, or "5 minutes and 4 seconds"
   for a 25-second incident).
7. **Unanchored auth parsing & unsafe dashboard rendering:** `auth_parser.py`
   used unanchored `.search()` checked in an order where SSH regexes ran before
   `SUDO_PATTERN`, lacked IP validation and `invalid user`/pubkey support, and
   `dashboard.js` inserted untrusted fields via `innerHTML`. (No live lab
   exploitation test was performed; this was corrected defensively based on
   static code review.)

## 2. Implemented Corrections

- **Chronological, explicit rule engine (`engine/chain_rules.py`,
  `engine/reconstruction_engine.py`):** Replaced ambiguous `any_order` with
  explicit `ordered`, `all_of`, and `any_of` stages; enforced strict `>`
  ordering between consecutive stages (equal timestamps allowed only within a
  stage); anchored windows on the first qualifying event; enforced full
  `min_count` without event reuse; added `match_all_chains()` and pure
  `reconstruct_incidents()`; and enforced configurable `host_aliases` and
  account continuity.
- **Stable identity (`engine/identity.py`):** Deterministic SHA-256 `evt_<16 hex>`
  IDs with occurrence disambiguation preserve identical independent events and
  provide reproducible fallback IDs for legacy records. Deterministic
  `inc_<16 hex>` IDs derive from `(chain_id, context_key, initial_event_ids)` so
  supporting evidence never alters incident identity.
- **Incident lifecycle & single persistence path (`engine/incident_lifecycle.py`,
  `engine/incident_store.py`):** Separated `status` (`open`/`closed`) from
  `suppressed`/`suppressed_by`, captured intermediate `SSH_FAILED_LOGIN` attempts
  strictly before `SSH_SUCCESS_LOGIN` in `brute_force_privesc`, implemented
  full-containment `recon_only` suppression, preserved closed immutability,
  and removed the double-save and blocking Ollama call.
- **Attribution safeguards (`parser/session_tracker.py`):** Added
  `(canonical_host, user)` scoping, TTL expiration, PID-aware termination,
  deterministic session IDs, and explicit `source_ip_origin` plus
  `session_attribution` (`direct`, `unique_session`, `ambiguous_same_ip`,
  `ambiguous_multi_ip`, `none`).
- **Atomic thread-safe JSON storage (`engine/json_storage.py`):** Per-path
  `threading.RLock` across full read-modify-write transactions, temp-file +
  `fsync()` + `os.replace()`, cleanup on failure, and explicit
  `CorruptedStorageError`.
- **Deterministic explainability & narration (`engine/explainability.py`,
  `narrator/deterministic.py`):** Generates structured matched-condition
  verification, rationale, limitations, and analyst-readable narratives offline
  from authoritative engine outputs.
- **Security & UI hardening (`config.py`, `api/app.py`, `dashboard/`,
  `parser/remote_log_reader.py`):** Centralized config defaulting to `127.0.0.1`,
  `StrictHostKeyChecking=yes`, removed wildcard CORS and `flask-cors`, added
  CSP + security headers + ID/pagination validation + sensitive redaction, and
  rebuilt the dashboard with safe DOM rendering and local assets only.

## 3. Verification via Automated Regression Tests

Automated tests under `tests/automated/` verify every remediated behavior
without requiring SSH, Suricata, Ollama, or live lab hosts:

- `test_identity.py`: unique event IDs, reload preservation, legacy fallback,
  identical independent event preservation, incident ID stability.
- `test_correlation_engine.py`: all 5 rules, `PORT_SCAN`/`SERVICE_PROBE` `any_of`,
  `all_of` min counts, lookahead/reuse rejection, equal timestamps, window
  boundaries, independent matches, cross-host and account isolation.
- `test_incident_lifecycle.py`: growing incidents, intermediate counts, closure
  without new events, late-event immutability, suppression, partial overlap,
  single persistence path, API status exclusion.
- `test_storage_reliability.py`: concurrent barrier writes, valid read snapshots,
  malformed JSON preservation, atomic replacement failure cleanup.
- `test_auth_parser_and_sessions.py`: anchored parsing, pubkey/invalid-user,
  repeated messages, misleading sudo command text, ambiguity/expiry/termination.
- `test_config_and_collectors.py`: config validation, SSH host verification,
  sanitized errors, cross-platform Suricata handler.
- `test_api_explainability_and_e2e.py`, `test_demo_and_refinements.py`, and
  `test_final_hardening.py`: API hardening, redaction, `met` vs `exceeded`
  rationale, grammar, same-IP ambiguity, collector health, guarded legacy
  scripts, full offline demo manifest verification, and end-to-end replay.
- `test_review_regressions.py`: regression tests added after independent review
  covering three reproduced edge cases — (1) cross-account `brute_force_privesc`
  continuity from Stage 0 through Stage 2 (rejecting mixed-account failures while
  discovering interleaved same-account sequences), (2) session validity and
  `session_id` matching (rejecting `terminated`, `expired`, `none`, ambiguous,
  and explicit `unknown` attribution while supporting reauthentication), and
  (3) minimum timestamp compatibility via `engine/time_utils.py` (UTC `Z`,
  explicit offsets, configurable `AEGIS_SOURCE_TIMEZONE`, live reference time,
  and preserving original timestamp strings without assuming UTC).

## 4. Live Integration Outcomes

On 31 December 2026, the improved guided validator verified all five rules in
an isolated Kali Linux / Metasploitable 2 lab. An earlier run verified three
of five: the remaining cross-source rules were correctly rejected because the
VM clocks differed by approximately 6,634 seconds. A separate interface
mismatch also prevented reconnaissance alerts from reaching the correlation
pipeline. Correcting the route interface and aligning the VM clocks allowed
all five categories to pass without loosening the engine semantics. The final
engineering suite reported 113 passing tests, and hosted Windows and Ubuntu CI
passed on code commit `d217139` ([run](https://github.com/HSR-009/Aegis/actions/runs/53001033267)).

See [live lab results](live_lab_results.md) for the actual evidence and
screenshots, including the distinction between observed and inferred source
attribution. This is controlled integration evidence, not an accuracy study.

## 5. Remaining Limitations

- In-process `threading.RLock` only (not multi-process locking; SQLite deferred to v2.0).
- Suricata input remains `fast.log` (EVE JSON and persistent checkpoints deferred to v2.0).
- Classic `auth.log` timestamps lack years and sub-second precision.
- Live validation covers one controlled laboratory configuration, not a general
  production deployment or a measurement of false-positive/negative rates.
