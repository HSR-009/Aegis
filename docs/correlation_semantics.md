# Aegis Correlation Semantics (v1.1)

This document defines the implemented detection rule requirements, ordering rules,
time-window enforcement, identity strategy, equal-timestamp handling, incident
lifecycle, suppression policy, late-event policy, and known limitations.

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
  using an optional caller-supplied `host_aliases` map (no target IPs hardcoded).
- **Account & IP continuity:** `brute_force_privesc` enforces Stage 1→2 account
  continuity; `privesc_via_user_switch` rejects conflicting observed `source_ip`
  values without fabricating missing `source_ip` fields.
- **Window anchoring and boundary:** The correlation window starts at the first
  qualifying event of Stage 0 (`window_deadline = start_time + time_window_seconds`)
  and is inclusive through the last required event. Additional evidence never
  extends `window_deadline`.
- **Equal-timestamp handling:** Events sort deterministically by
  `(timestamp, event_id)`. Equal timestamps are allowed **within the same stage**
  (`equal_timestamp_within_stage: true`) but never imply ordering across distinct
  consecutive stages (`stage[k+1].timestamp > stage[k].end_time`).

## 3. Identity Strategy

- **Event IDs (`engine/identity.py`):** Deterministic `evt_<16 hex>` IDs derived
  from SHA-256 of `(occurrence, canonical_fields)`. Identical independent events
  receive distinct IDs and are never deduplicated. Legacy records without IDs
  receive reproducible fallback IDs on load without rewriting files on disk.
- **Incident IDs (`engine/identity.py`):** Deterministic `inc_<16 hex>` IDs derived
  from `(chain_id, normalized_context_key, sorted_initial_event_ids)`. Additional
  supporting evidence never changes an established incident ID.

## 4. Incident Lifecycle (`engine/incident_lifecycle.py`)

Incidents carry two independent lifecycle concepts:

- **`status`**: `"open"` or `"closed"`.
- **Suppression metadata**: `suppressed` (`bool`) and `suppressed_by` (sorted list
  of parent incident IDs).

Evidence fields separate:

- `initial_event_ids`: minimal qualifying events that created the incident.
- `supporting_event_ids`: later qualifying events attached while the incident was open.
- `observed_event_counts`: actual observed count per `event_type`.
- `required_event_counts`: rule minimum requirements per stage.

### Supporting Evidence vs Independent Incidents

1. Events already owned (`initial_event_ids` ∪ `supporting_event_ids`) by existing
   incidents of a given rule are claimed for that rule before searching for new
   candidates.
2. Fresh unclaimed events that form a complete sequence produce a **distinct**
   incident with a new `id`, even from the same source and within an overlapping
   window.
3. Remaining unclaimed events attach as supporting evidence to an **open** incident
   only when they match the rule's enrichable post-stage event types, target host,
   link key, account/IP constraints, and original `[start_time, window_deadline]`.
   (`recon_to_bruteforce`: `SSH_FAILED_LOGIN`; `recon_to_access`: `SSH_SUCCESS_LOGIN`;
   `brute_force_privesc`: `SUDO_EXECUTION`; `privesc_via_user_switch`: `USER_SWITCH`.)
4. If an event ambiguously matches more than one open incident of the same rule, it
   is conservatively left unattached rather than guessed.
5. `recon_only` is not enriched with additional recon events so unrelated scans stay
   independent.

### Closure and `reference_time`

- Callers inject `reference_time` explicitly. For offline replay (`reference_time=None`),
  it is derived deterministically from dataset/incident timestamps without consulting
  the system clock.
- Mixing timezone-aware and naive datetimes raises `ValueError`.
- An open incident closes (`status="closed"`, `closed_at=reference_time`) when
  `reference_time > window_deadline`, even when no new events arrive.
- Closed incidents remain immutable except for suppression presentation/audit
  metadata (`suppressed`, `suppressed_by`) if a superseding larger incident forms
  later.

## 5. Reconnaissance Overlap Suppression

- A `recon_only` incident is marked `suppressed=True` with `suppressed_by=[...]`
  if and only if its **entire** event ID set is a subset of a qualifying
  `recon_to_bruteforce` or `recon_to_access` incident.
- Partially overlapping `recon_only` groups and independent reconnaissance remain
  unsuppressed and visible.
- Suppressed incidents remain stored for auditability and are excluded from default
  API incident listings (`/api/incidents`) and `/api/status` counts. Direct lookup
  via `/api/incidents/<id>` retains audit access.

## 6. Late-Event Policy

- Late events inside an **open** incident's original window attach as supporting
  evidence without changing `id` or `window_deadline`.
- Late events targeting an already **closed** incident neither modify it nor
  reconstruct a duplicate incident (existing incident events remain claimed per rule).
- Repeated runs with identical inputs and `reference_time` are idempotent and produce
  zero disk writes.

## 7. Single Persistence Path & Remaining Limitations

- `engine/reconstruction_engine.py` is pure (reconstructs candidates only).
- `engine/incident_store.reconcile_and_persist_incidents()` performs reconciliation
  and persistence in one atomic transaction without invoking Ollama.
- Hardened parsing, session attribution provenance, API/dashboard security updates,
  and deterministic narration belong to later milestones.
- `auth.log` timestamps have 1-second resolution, so distinct stages sharing the
  exact same second are conservatively rejected.
