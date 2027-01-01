# AEGIS — Explainable Security Incident Reconstruction

Aegis correlates Linux authentication records and Suricata `fast.log` alerts
into structured, evidence-based security incidents. Instead of surfacing
disconnected alerts one line at a time, Aegis reconstructs what happened, when
it happened, how the events are connected, and why the observed evidence
satisfies a detection rule.

**v1.1 validation:** 113 automated tests reported passing • Windows and Ubuntu [CI passed](https://github.com/HSR-009/Aegis/actions/runs/53001033267) • all five rules verified in a live, isolated Kali Linux / Metasploitable 2 lab on 31 December 2026. [View live results](docs/live_lab_results.md).

**v1.1 maintenance validation:** 166 automated tests passed, including SSH failed-login parsing and collector reliability regressions. [Windows and Ubuntu CI passed](https://github.com/HSR-009/Aegis/actions/runs/53123763564) on the maintenance code commit `4e173ec`. The live laboratory results above refer to the original v1.1 validation run; the maintenance fixes have not been retested in the live lab.

![Aegis Obsidian Offline Demonstration Dashboard](docs/screenshots/v1.1/01-dashboard.png)

*Offline demonstration using synthetic evidence; actual live captures are documented separately below.*

## The Problem

Individual log events are frequently ambiguous: a failed SSH login could be a
typo, a port scan alert could be routine discovery, and a `sudo` entry could be
legitimate administration. Reviewing them independently forces analysts to
manually stitch timelines across host and network logs.

Aegis groups related events using explicit chronological rules, preserves
attribution provenance (`observed`, `inferred`, or `unknown`), and generates
deterministic, auditable explanations without requiring an external LLM service.

## Key Features

- **Rule-based chronological correlation** across five structured detection
  rules with explicit `ordered`, `all_of`, and `any_of` stages, strict ordering
  between consecutive stages, inclusive window boundaries, configurable host
  aliases, and multiple independent incident detection.
- **Stable event and incident identity** using deterministic SHA-256 IDs
  (`evt_<16 hex>`, `inc_<16 hex>`), preserving identical independent events
  and keeping incident identity fixed as supporting evidence grows.
- **Incident lifecycle & suppression** separating `open`/`closed` state from
  `suppressed`/`suppressed_by` metadata, capturing intermediate failure counts
  before successful logins, enforcing immutable deadlines, and suppressing
  redundant standalone reconnaissance only when fully contained in a larger
  incident.
- **Session attribution safeguards** scoping SSH sessions by `(host, user)`
  with TTL expiry, PID-aware termination, and explicit ambiguity detection
  (including simultaneous sessions sharing one IP).
- **Atomic, thread-safe JSON storage** with per-path `threading.RLock` across
  full read-modify-write transactions, temp-file + `fsync()` + `os.replace()`,
  and explicit error reporting instead of silently wiping malformed JSON.
- **Evidence-based explainability & deterministic narration** producing
  natural-language summaries, detailed narratives, rule rationales, and
  explicit evidentiary limitations completely offline (no Ollama dependency).
- **Hardened local investigation dashboard** built with vanilla HTML, CSS,
  and JavaScript (no external CDNs, strict same-origin CSP, zero `innerHTML`
  or inline handlers, keyboard/Escape/focus-trap accessibility).
- **Reproducible offline demonstration** (`python main.py --demo`) running
  synthetic RFC 5737 fixtures through the real parsing, correlation, lifecycle,
  and API pipeline into isolated temporary storage.

## Quick Start — Offline Demonstration

No Kali Linux, Metasploitable 2, SSH, Suricata, Ollama, or internet service is
required.

**Windows PowerShell (verified):**

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe main.py --demo
```

Optional port override:

```powershell
.\.venv\Scripts\python.exe main.py --demo --port 5055
```

**Linux (verified on Kali; macOS not independently verified):**

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
python main.py --demo
```

Open `http://127.0.0.1:5000` (or the configured `--port`).

The demo uses **synthetic** fixtures under [`demo/fixtures/`](demo/fixtures/)
(RFC 5737 IP ranges `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`),
writes to a temporary directory deleted on exit, and never modifies `data/`.

Verified demo output: **48** normalized events, **6** visible incidents
(`1 CRITICAL`, `2 HIGH`, `3 MEDIUM`), **2** suppressed `recon_only` incidents,
and **6** negative/benign scenarios producing zero incidents.

## Example Reconstructed Incident

From the built-in synthetic demo (`brute_force_privesc` on `web-app-01`):

- **Investigation summary (deterministic):**
  > Seven failed SSH authentication attempts originated from 192.0.2.10 against
  > account student on web-app-01. Eleven seconds after the final failure,
  > authentication succeeded. Thirteen seconds later, sudo activity targeting
  > root was recorded.
- **Detection rationale:**
  > The observed sequence exceeded the configured threshold of five
  > authentication failures (7 recorded) and completed all required stages
  > within 42 seconds, inside the 300-second correlation window.
- **Evidence limitations:**
  > The source associated with sudo activity was inferred from a single matching
  > unexpired session. These records do not establish whether the
  > authentication or privileged activity was unauthorized.

## Architecture

See [`docs/architecture.md`](docs/architecture.md) for the full Mermaid
diagram, data contracts, and component details.

```text
auth.log / Suricata fast.log  (or demo/fixtures/* in --demo mode)
  -> anchored parsers & normalization
  -> host/user SessionTracker attribution (observed | inferred | unknown)
  -> thread-safe atomic JSON event store
  -> pure chronological rule engine
  -> incident lifecycle reconciliation & recon suppression
  -> authoritative explanation & deterministic narrative
  -> atomic JSON incident store
  -> hardened Flask API (127.0.0.1)
  -> Aegis Obsidian investigation dashboard
```

## Supported Detection Rules

| Rule ID | Display Name | Severity | Link By | Window | Requirement |
| --- | --- | --- | --- | --- | --- |
| `recon_only` | Reconnaissance Activity | `MEDIUM` | `source_ip` | `600s` | `PORT_SCAN` OR `SERVICE_PROBE` (min 1) |
| `recon_to_bruteforce` | Reconnaissance and SSH Login Failures | `HIGH` | `source_ip` | `600s` | Recon (`any_of`) → `SSH_FAILED_LOGIN` (min 3) |
| `recon_to_access` | Reconnaissance Followed by SSH Access | `HIGH` | `source_ip` | `600s` | Recon (`any_of`) → `SSH_SUCCESS_LOGIN` (min 1) |
| `brute_force_privesc` | SSH Failures, Login and Sudo Activity | `CRITICAL` | `source_ip` | `300s` | Same-account `SSH_FAILED_LOGIN` (min 5) → `SSH_SUCCESS_LOGIN` (min 1) → valid-session `SUDO_EXECUTION` (min 1) |
| `privesc_via_user_switch` | SSH Login and User Switching | `MEDIUM` | `user` | `300s` | `SSH_SUCCESS_LOGIN` (min 1) → valid-session `USER_SWITCH` (min 1, non-conflicting observed IP) |

All rules require consistent target host identity via configurable
`AEGIS_HOST_ALIASES`. Equal timestamps are allowed within the same stage but
never establish ordering across distinct consecutive stages. Aware ISO
timestamps (including `Z` and explicit offsets) compare as UTC instants; naive
timestamps never default silently to UTC (configure `AEGIS_SOURCE_TIMEZONE`
when mixing aware and naive log sources).

## Session Attribution & Evidence Limitations

- `observed`: source address directly recorded in the source log.
- `inferred`: uniquely matched to a single unexpired preceding active session.
- `unknown`: missing session, expired/terminated session, ambiguous
  simultaneous sessions (including multiple sessions from the same IP), or
  legacy records lacking provenance.

Aegis reports rule-defined sequences — it does **not** claim confirmed
compromise, unauthorized access, malicious intent, successful exploitation, or
confidence scores.

## Investigation Dashboard

The Aegis Obsidian dashboard provides a normalized event feed, reconstructed
incident cards, backend-computed totals, and a six-section investigation modal:

1. Incident overview (with stable ID copy control)
2. Evidence-based investigation summary
3. Connected chronological timeline (expandable grouped failure attempts)
4. Aligned rule-verification checklist and rationale
5. Applicable evidence limitations
6. Expandable supporting evidence with sanitized log excerpts

Additional screenshots: [`docs/screenshots/v1.1/`](docs/screenshots/v1.1/).
Historical lab screenshots remain preserved in [`docs/screenshots/`](docs/screenshots/).

## Live Laboratory Setup

Aegis is designed as a **local laboratory tool** originally built for an
isolated Kali Linux ↔ Metasploitable 2 setup. Copy `.env.example` to `.env`,
configure `AEGIS_TARGET_HOST`, `AEGIS_SSH_USER`, `AEGIS_SSH_KEY_PATH`,
`AEGIS_SSH_KNOWN_HOSTS`, `AEGIS_SURICATA_LOG_PATH`, and `AEGIS_HOST_ALIASES`,
and run `python main.py`. See [the live lab guide](docs/live_lab_validation.md)
for prerequisites and the guided validator. Use an isolated lab you own or are
explicitly authorized to test.

### Live results — 31 December 2026

All five expected rule categories passed in one guided live validation run.
The actual dashboard snapshot showed 23 normalized events and 7 visible
incidents (1 critical, 3 high, 3 medium; 5 open at capture time). Multiple
independent matches can produce more incident records than rule categories.

![Aegis live monitoring dashboard on Kali Linux](docs/screenshots/v1.1/live/02-live-dashboard.webp)

![Critical incident reconstructed from real laboratory log records](docs/screenshots/v1.1/live/06-critical-incident.webp)

Read the [live laboratory results and screenshot gallery](docs/live_lab_results.md)
for the five-rule report, evidence timelines, attribution limitations, and the
clock-skew issue resolved during integration. These are controlled lab tests,
not a measurement of detection accuracy or real-world attack prevalence.

## Automated Testing

Automated tests are isolated under `tests/automated/` and require no SSH,
Suricata, Ollama, or live lab hosts:

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

The original v1.1 engineering test run reported **113 passing tests**. The GitHub Actions
workflow ([`.github/workflows/tests.yml`](.github/workflows/tests.yml)) passed
on Ubuntu and Windows (Python 3.13) at validated code commit
`d217139`: [successful hosted run](https://github.com/HSR-009/Aegis/actions/runs/53001033267).

The v1.1 maintenance code passed **166 automated tests** and the offline
demo continued to produce 48 normalized events, 6 visible incidents and 2
suppressed incidents. [Hosted maintenance CI](https://github.com/HSR-009/Aegis/actions/runs/53123763564) passed on Ubuntu and Windows.

## Application Security Considerations

- Binds to `127.0.0.1` by default; no unrestricted CORS (`flask-cors` removed).
- Remote exposure requires external authentication and transport security.
- SSH collector uses `StrictHostKeyChecking=yes`, `BatchMode=yes`, and no
  `shell=True`; legacy `ssh-rsa` is opt-in only for isolated lab targets.
- Strict CSP, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
  `Referrer-Policy: no-referrer`, and `Cache-Control: no-store` on `/api/*`.
- Strict incident ID validation, bounded pagination (`limit` 1..500), raw log
  omission on summary endpoints, and sensitive metadata/excerpt redaction.
- Safe DOM rendering with `textContent` and explicit event listeners only.

## Known Limitations

- **JSON storage & single-process locking:** Synchronization uses in-process
  `threading.RLock`; multi-process durability requires SQLite (v2.0).
- **Suricata `fast.log`:** Alerts are parsed from `fast.log`, not EVE JSON.
- **No persistent collector checkpoints:** Both live collectors start at the
  end of their log files (`start_at_end=True` for local Suricata `fast.log`,
  `tail -n 0 -F` for remote `auth.log`) and do not maintain persistent ingestion
  checkpoints. Records already present when collection starts are not
  automatically replayed, and events generated while Aegis is stopped or
  disconnected can be missed. Remote authentication log rotation handling is
  improved by following the filename with `-F`, though `-F` does not guarantee
  zero data loss during rotation, disconnects, or downtime. Fully restart-safe
  ingestion, durable checkpoints, and recovery of missed events remain future
  work (v2.0).
- **Syslog timestamp precision:** Classic `auth.log` timestamps lack explicit
  years and sub-second precision.
- **Validation scope:** Live verification covers one controlled Kali Linux /
  Metasploitable 2 configuration. It does not establish production readiness,
  detection accuracy across environments, or resistance to all attacks.

## Documentation & Case Study

- [`docs/engineering_case_study.md`](docs/engineering_case_study.md) — audit
  findings, remediations, and regression coverage
- [`docs/correlation_semantics.md`](docs/correlation_semantics.md) — rule,
  identity, lifecycle, suppression, and late-event semantics
- [`docs/storage.md`](docs/storage.md) — atomic JSON storage guarantees and limits
- [`docs/security_and_explainability.md`](docs/security_and_explainability.md) —
  configuration, parsing, attribution, security, and narration
- [`docs/offline_demo.md`](docs/offline_demo.md) — offline demo walkthrough
- [`docs/live_lab_validation.md`](docs/live_lab_validation.md) — Kali lab setup and validation guide
- [`docs/live_lab_results.md`](docs/live_lab_results.md) — actual 5/5 live results and evidence screenshots
- [`CHANGELOG.md`](CHANGELOG.md) — release and maintenance notes

## Roadmap (v2.0)

- SQLite persistence backend
- Structured Suricata EVE JSON ingestion
- Persistent collector checkpoints and restart-safe deduplication
- Optional asynchronous local Ollama narration worker
- Extended session lifecycle tracking

## License

No license file is currently included in this repository. All rights remain
with the repository owner until an explicit license is chosen.
