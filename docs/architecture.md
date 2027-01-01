# Aegis — Architecture (v1.1)

Aegis correlates Linux authentication records and Suricata `fast.log` alerts
into explainable multi-stage incidents using deterministic rule evaluation,
lifecycle reconciliation, and evidence-based narration.

## Pipeline Overview

```mermaid
flowchart TD
    subgraph Live ["Live Mode (configured via .env / env vars)"]
        A1["Remote auth.log (SSH)"] --> B1["remote_log_reader.py"]
        A2["Local Suricata fast.log"] --> B2["suricata_log_reader.py"]
    end

    subgraph Demo ["Offline Demo Mode (--demo)"]
        D1["demo/fixtures/auth.log"]
        D2["demo/fixtures/fast.log"]
    end

    B1 --> P1["parser/auth_parser.py"]
    D1 --> P1
    B2 --> P2["parser/suricata_parser.py"]
    D2 --> P2

    P1 --> S["parser/session_tracker.py"]
    P2 --> ES["parser/event_store.py (atomic JSON)"]
    S --> ES

    ES --> RE["engine/reconstruction_engine.py (pure)"]
    R["engine/chain_rules.py (5 rules)"] --> RE
    ID["engine/identity.py"] --> ES
    ID --> RE

    RE --> LC["engine/incident_lifecycle.py"]
    LC --> EX["engine/explainability.py"]
    EX --> DN["narrator/deterministic.py"]
    LC --> IS["engine/incident_store.py (atomic JSON)"]

    IS --> API["api/app.py (Flask, 127.0.0.1)"]
    ES --> API
    API --> UI["dashboard/ (HTML, CSS, JS, local SVG)"]
```

## Components and Data Contracts

- **Normalized Event Schema (`parser/event_schema.py`):**
  `event_id`, `timestamp` (ISO 8601), `event_type`, `source_ip`, `dest_ip`,
  `user`, `target_user`, `host`, `auth_method`, `process`, `pid`,
  `source_ip_origin` (`observed` / `inferred` / `unknown` / `None` for legacy),
  `timestamp_uncertain`, `severity`, `metadata`, `raw`.
- **Event & Incident Identity (`engine/identity.py`):**
  Deterministic SHA-256 IDs (`evt_<16 hex>` with occurrence disambiguation for
  identical independent events; `inc_<16 hex>` derived from `chain_id`,
  normalized `context_key`, and sorted `initial_event_ids`).
- **Correlation Semantics (`engine/reconstruction_engine.py`, `engine/chain_rules.py`):**
  Pure matching across five rules (`recon_only`, `recon_to_bruteforce`,
  `recon_to_access`, `brute_force_privesc`, `privesc_via_user_switch`). Supports
  explicit `ordered`, `all_of`, and `any_of` stages, strict `>` ordering across
  distinct stages, equal timestamps allowed within a stage only, configurable
  `host_aliases`, account continuity, and multiple independent non-overlapping matches.
- **Session Attribution (`parser/session_tracker.py`):**
  Tracks active sessions per `(canonical_host, user)` with TTL expiry and
  PID-aware termination. Distinguishes `direct`, `unique_session`,
  `ambiguous_same_ip`, `ambiguous_multi_ip`, and `none`. Ambiguous sessions
  never silently complete session-dependent rules.
- **Incident Lifecycle (`engine/incident_lifecycle.py`):**
  Separates `status` (`open`/`closed`) from suppression metadata (`suppressed`,
  `suppressed_by`). Tracks immutable `window_deadline`, `initial_event_ids`,
  `supporting_event_ids`, `observed_event_counts`, and `required_event_counts`.
  Intermediate `SSH_FAILED_LOGIN` attempts before `SSH_SUCCESS_LOGIN` are
  captured for `brute_force_privesc`. Full-containment `recon_only` suppression
  preserves partial overlaps and standalone recon.
- **Storage Reliability (`engine/json_storage.py`):**
  In-process per-path `threading.RLock` across full read-modify-write
  transactions, same-directory temp file + `fsync()` + `os.replace()`, cleanup
  on failure, and explicit `CorruptedStorageError` (HTTP `503` in API).
- **Authoritative Explainability & Narration (`engine/explainability.py`, `narrator/deterministic.py`):**
  The correlation engine owns classification. Deterministic narration builds
  `summary`, `narrative`, `rationale`, `limitations`, and
  `narrative_source="deterministic"` offline with zero Ollama dependency.
  `narrator/narrator.py` is preserved untouched for optional future v2.0 use.
- **Live vs Offline Execution (`main.py`, `demo/runner.py`):**
  `--demo` loads synthetic RFC 5737 fixtures into a per-instance temporary
  directory deleted on exit, never touches `data/`, and sets `mode="demo"`.
  Live mode validates SSH/Suricata config and exposes `CollectorHealth` in
  `/api/status` (`status="degraded"` if any required collector fails).

## Known Architectural Limitations

- **JSON storage & single-process locking:** `threading.RLock` protects threads
  within one process only; multi-process durability and SQLite are v2.0.
- **Suricata `fast.log`:** Alerts are parsed from `fast.log`, not EVE JSON.
- **No persistent collector checkpoints:** Both live collectors start at the
  end of their log files (`start_at_end=True` for local Suricata `fast.log`,
  `tail -n 0 -F` for remote `auth.log`) and do not maintain persistent ingestion
  checkpoints. Records already present when collection starts are not
  automatically replayed, and events generated while Aegis is stopped or
  disconnected can be missed. Remote authentication log rotation handling is
  improved by following the filename with `-F`, though `-F` does not guarantee
  zero data loss during rotation, disconnects, or downtime. Fully restart-safe
  ingestion, durable checkpoints, and recovery of missed events are deferred to
  v2.0.
- **Single-second syslog resolution:** Classic `auth.log` timestamps lack years
  and sub-second precision; distinct stages sharing the exact same second are
  conservatively rejected.
- **No asynchronous LLM worker:** Ollama narration is disabled by default in v1.1.
