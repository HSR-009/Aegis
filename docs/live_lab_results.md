# Aegis v1.1 — Live Laboratory Results

**31 December 2026 | Controlled, authorized isolated VM laboratory**

All five expected detection rules were verified in one live run. Unlike the
offline demo, this run used actual Suricata and remote Linux authentication log
records collected by the running application. The activities were authorized
test actions, not evidence of a real compromise.

## Test environment and verification

| Item | Observed result |
| --- | --- |
| Platform | Kali Linux and Metasploitable 2 in VirtualBox |
| Network | Isolated host-only lab; Suricata monitored the correct route interface (`eth1`) |
| Collector status at preflight | Auth reader, Suricata reader, and engine healthy |
| VM timezone / clock check | Both EST (UTC−05:00); measured skew −3.35 s |
| Validation | 5/5 expected rule categories verified |
| Automated tests | 113 passing, as reported by the final engineering run |
| Hosted CI | [Ubuntu and Windows, Python 3.13 — success](https://github.com/HSR-009/Aegis/actions/runs/53001033267) |
| Validated code revision | `d217139016549bdc5e6c5c4210ad41e88bcb1319` |

The guided validator checked the local route, collector health, SSH
connectivity and clock consistency before starting. The operator supplied
authorized credentials through hidden prompts before the timed stages. The
terminal report confirmed fresh incident identifiers for all expected rules.

## Rule verification results

| Rule | Severity | Actual verified incident ID | Result |
| --- | --- | --- | --- |
| `recon_only` | Medium | `inc_db2ad61cd2fdf36d` | PASS |
| `recon_to_bruteforce` | High | `inc_e13f337c6338d793` | PASS |
| `recon_to_access` | High | `inc_7f0b2755464c4c93` | PASS |
| `brute_force_privesc` | Critical | `inc_cd86654fd80ca221` | PASS |
| `privesc_via_user_switch` | Medium | `inc_678fb5dcc7981ebb` | PASS |

![Actual terminal output confirming five of five expected rules](screenshots/v1.1/live/01-validation-report.webp)

The validator saved a sanitized JSON report locally at
`/tmp/aegis-final-validation.json`. This record documents the supplied terminal
output and captures; the original JSON report is not included here.

## Live dashboard

![Actual Aegis dashboard running on Kali Linux](screenshots/v1.1/live/02-live-dashboard.webp)

The screenshot shows **23 normalized events**, **7 visible incidents**,
**1 critical**, **3 high** and **5 open** at the time of capture. The number
of incident records is not the number of rule categories. Separate qualifying
sequences may produce separate incidents. Standalone reconnaissance can also
be suppressed when its entire evidence set is contained in a larger match;
the earlier verified result remains valid.

## Example investigations

### Critical — SSH failures, login and sudo activity

![Critical incident summary and timeline](screenshots/v1.1/live/06-critical-incident.webp)

The captured investigation reports five failed SSH authentications, a successful
public-key login and a sudo record targeting root, all for the same account and
target host (7 evidence records; reported duration 21 seconds). The login's
source was observed in the log; sudo source attribution is inferred from
session context. A matching rule does not establish unauthorized activity.

### High — reconnaissance followed by SSH access

![Reconnaissance and login investigation](screenshots/v1.1/live/03-recon-access.webp)

This screenshot shows a separate qualifying recon/access incident
(`inc_76f8583c666e9a4d`), with two records and a reported duration of 33.9
seconds. The host alias mapping correlates the network address in the Suricata
record with the hostname in the authentication record.

![Rule requirements and evidence limitations](screenshots/v1.1/live/04-detection-rationale.webp)

![Supporting log evidence](screenshots/v1.1/live/05-supporting-evidence.webp)

### Medium — SSH login and user switching

![User-switch incident summary and timeline](screenshots/v1.1/live/07-user-switch.webp)

The investigation preserves the original authenticated account and the target
account; the user-switch source association is labeled inferred. The screenshot
shows two records and a one-second duration.

## Engineering lesson: correct the evidence, not the rule

An earlier run verified three of five rules. Cross-source correlation failed
because the VM clocks differed by roughly 6,634 seconds, reversing the apparent
ordering of the network and SSH records. A separate run also exposed a capture
interface mismatch. The final validation aligned the clocks and monitored the
correct interface. No detection thresholds or correlation windows were relaxed.

## Scope and limitations

- The captures are genuine user-supplied screenshots of this controlled run;
  they are separate from the synthetic demo fixtures.
- The 5/5 result means the five configured rule categories were observed in this
  particular run; it is not a 100% detection accuracy or false-positive claim.
- Classic syslog timestamps have limited precision and may lack an explicit
  year; source attribution can be inferred or unknown.
- The application remains a local, single-process laboratory tool, not a
  production SIEM. Storage and ingestion limitations remain documented in the
  [architecture](architecture.md).

For reproduction prerequisites, secure configuration and the guided validator,
see the [live laboratory validation guide](live_lab_validation.md).
