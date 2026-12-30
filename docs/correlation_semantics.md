# Aegis Correlation Semantics (v1.1 — Milestone 1)

This document defines the implemented detection rule requirements, ordering rules,
time-window enforcement, identity strategy, equal-timestamp handling, and known
limitations in Aegis v1.1 Milestone 1.

## 1. Detection Rules

All five existing rule IDs, severity levels, numerical thresholds, and time windows
are preserved. Display names avoid asserting confirmed malicious compromise or
privilege escalation from log patterns alone.

| Rule ID | Severity | Link By | Window | Stage Requirements |
| --- | --- | --- | --- | --- |
| `recon_only` | `MEDIUM` | `source_ip` | `600s` | `any_of`: `PORT_SCAN` (min 1) **OR** `SERVICE_PROBE` (min 1) |
| `recon_to_bruteforce` | `HIGH` | `source_ip` | `600s` | Stage 0 `any_of`: `PORT_SCAN` OR `SERVICE_PROBE` (min 1) → Stage 1: `SSH_FAILED_LOGIN` (min 3) |
| `recon_to_access` | `HIGH` | `source_ip` | `600s` | Stage 0 `any_of`: `PORT_SCAN` OR `SERVICE_PROBE` (min 1) → Stage 1: `SSH_SUCCESS_LOGIN` (min 1) |
| `brute_force_privesc` | `CRITICAL` | `source_ip` | `300s` | Stage 0: `SSH_FAILED_LOGIN` (min 5) → Stage 1: `SSH_SUCCESS_LOGIN` (min 1) → Stage 2: `SUDO_EXECUTION` (min 1, same account as Stage 1) |
| `privesc_via_user_switch` | `MEDIUM` | `user` | `300s` | Stage 0: `SSH_SUCCESS_LOGIN` (min 1) → Stage 1: `USER_SWITCH` (min 1, no conflicting observed `source_ip`) |

### Stage Operators

- **Ordered single-type stage** (`{"event_type": T, "min_count": N}`): collects `N`
  distinct unused events of type `T`.
- **Unordered all-of group** (`{"all_of": [...]}`): every requirement in the group
  must collect its full `min_count` of distinct unused events before the next stage
  may begin.
- **Unordered any-of group** (`{"any_of": [...]}`): completes as soon as any single
  branch reaches its `min_count` of distinct unused events.

Stage matching stops immediately once a stage's requirement is satisfied; future
events never look ahead to retroactively complete an earlier stage.

## 2. Ordering, Context, and Time Windows

- **Target host scoping:** Events are grouped by `(canonical_target_host, link_key)`
  where `canonical_target_host` resolves `dest_ip` (when present) or `host` using
  an optional caller-supplied `host_aliases` map (no target IPs are hardcoded).
  Events from different target hosts never correlate into a single incident.
- **Account & IP continuity:**
  - `brute_force_privesc` requires Stage 2 (`SUDO_EXECUTION`) to match the account
    authenticated in Stage 1 (`SSH_SUCCESS_LOGIN`), preventing unrelated users
    behind the same IP from being combined.
  - `privesc_via_user_switch` rejects conflicting observed `source_ip` values while
    never fabricating missing `source_ip` fields on `USER_SWITCH` events.
- **Window anchoring and boundary:** The correlation window starts at the first
  qualifying event of Stage 0 (unrelated earlier events never anchor the window)
  and applies inclusively through the last required event
  (`last_timestamp <= anchor_timestamp + time_window_seconds`).
- **Event reuse:** An event index may be used at most once inside a single match,
  including when multiple requirements share the same `event_type`.
- **Multiple independent matches:** `match_all_chains()` and
  `reconstruct_incidents()` continue scanning past each completed match to detect
  subsequent independent sequences from the same source or user. `match_chain()`
  remains available as a backward-compatible single-match wrapper.

## 3. Equal-Timestamp Handling

- Within each group, events are sorted deterministically by
  `(timestamp, event_id)`.
- Equal timestamps **are permitted within the same stage** (for example, multiple
  `SSH_FAILED_LOGIN` records logged within the same second) and recorded via
  `equal_timestamp_within_stage: true`.
- Equal timestamps **never establish ordering across distinct consecutive stages**:
  every event in stage `k + 1` must satisfy `timestamp > stage_k_end_time`.

## 4. Identity Strategy

- **Event IDs (`engine/identity.py`):**
  - Newly persisted events receive a unique deterministic ID (`evt_<16 hex>`)
    derived from SHA-256 of `(occurrence, canonical_fields)` before writing to
    storage. Existing `event_id` values are preserved unchanged.
  - Legacy datasets lacking `event_id` receive reproducible fallback IDs based on
    record fields and 0-based occurrence order in the original dataset without
    rewriting source files.
  - Independently occurring identical events are preserved with distinct IDs and
    are never deduplicated by timestamp or content alone.
- **Incident IDs (`engine/identity.py`):**
  - Deterministic SHA-256 identifiers (`inc_<16 hex>`) derived from
    `(chain_id, normalized_context_key, sorted_initial_event_ids)`.
  - Additional supporting evidence does not alter an established incident ID.

## 5. Remaining Limitations (Deferred Beyond Milestone 1)

- Incident growth persistence, window-based incident closure, late-event
  persistence policy, standalone `recon_only` overlap suppression, and removal of
  double persistence in `run_engine()`/`main.py` are deferred to the next task.
- Concurrent JSON file locking and atomic replacement, hardened auth/Suricata
  parsing, session attribution provenance, API/dashboard security hardening, and
  deterministic narration belong to Milestones 2 and 3.
- Sub-second precision in `auth.log` is unavailable from syslog timestamps, so
  distinct stages occurring within the same wall-clock second are conservatively
  rejected rather than assumed ordered.
