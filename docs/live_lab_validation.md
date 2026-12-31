# Aegis v1.1 — Live Laboratory Validation Guide

This guide covers validating Aegis v1.1 in the authorized **Kali Linux +
Metasploitable 2** isolated host-only laboratory.

## Status Summary

- **Verified on Windows 11:** Unit/integration tests, offline `--demo` replay,
  atomic JSON storage, Flask API security headers, deterministic narration, and
  mocked collector/toolkit tests.
- **Actual Live Run Finding (3/5 rules verified prior to toolkit upgrade):**
  - `recon_only`, `brute_force_privesc`, and `privesc_via_user_switch` **passed**.
  - `recon_to_bruteforce` and `recon_to_access` were **correctly rejected** by
    the engine because Metasploitable's clock (`09:27:55`) was **~6,634 seconds
    (1h 50m 34s) behind** Kali's clock (`11:18:29`). Because cross-source
    ordering requires `PORT_SCAN` strictly before SSH events within `600s`,
    the engine behaved accurately.
- **Final live validation passed (31 December 2026):** after correcting the
  route interface and synchronizing clocks (reported skew -3.35 seconds), all
  five expected rules passed in one guided run. All three collectors reported
  healthy. See [actual results and screenshots](live_lab_results.md).
- **Hosted CI:** Ubuntu and Windows both passed on the validated code commit
  `d217139` ([run](https://github.com/HSR-009/Aegis/actions/runs/53001033267)). The final engineering suite reported 113 passing tests.

## Prerequisites

- Isolated host-only lab network (no internet exposure).
- Python 3.11+ with `venv`.
- Existing SSH key with read access to remote `/var/log/auth.log`.
- Verified SSH host key entry in a dedicated `known_hosts` file (do **not**
  disable host key checking).
- Suricata running locally on Kali and monitoring the **exact interface** that
  routes to the lab target (e.g., `eth1` or `vboxnet0`).
- **Synchronized clocks and matching timezones** between Kali and
  Metasploitable 2 (or configure `AEGIS_SOURCE_TIMEZONE` if timezones differ).

## Setup

```bash
python3 -m venv .venv-v11
source .venv-v11/bin/activate
pip install -r requirements-dev.txt
cp .env.example .env
```

Set in `.env` (never commit `.env` or private keys):

- `AEGIS_BIND_HOST=127.0.0.1`
- `AEGIS_PORT=5000`
- `AEGIS_TARGET_HOST=<target-ip>`
- `AEGIS_SSH_USER=<ssh-user>`
- `AEGIS_SSH_KEY_PATH=<path-to-private-key>`
- `AEGIS_SSH_KNOWN_HOSTS=<path-to-known_hosts>`
- `AEGIS_REMOTE_AUTH_LOG_PATH=/var/log/auth.log`
- `AEGIS_SURICATA_LOG_PATH=/var/log/suricata/fast.log`
- `AEGIS_HOST_ALIASES=<target-ip>=<target-hostname>`
- `AEGIS_SSH_LEGACY_ALGORITHMS=true` *(only inside isolated Metasploitable 2 lab)*
- `AEGIS_OLLAMA_ENABLED=false`

## Single-Command Guided Live Validation (Kali)

1. Synchronize clocks between Kali and Metasploitable before starting (for
   example, via NTP or setting the target clock to match Kali UTC time).
2. Start Aegis with fresh isolated storage outside the repo:
   ```bash
   RUN_DIR=$(mktemp -d "$HOME/aegis-live-final.XXXXXX")
   AEGIS_EVENTS_PATH="$RUN_DIR/events.json" AEGIS_INCIDENTS_PATH="$RUN_DIR/incidents.json" python main.py
   ```
3. In a second terminal, run the single-command validator:
   ```bash
   cd ~/aegis
   source .venv-v11/bin/activate
   bash simulate/attack_sim.sh
   ```

What `simulate/validate_live.py` does automatically:

1. **Preflight checks (aborts before timed stages if anything fails):**
   - Validates `AEGIS_TARGET_HOST` is a directly connected private IPv4 lab host.
   - Identifies the route interface and confirms a running Suricata process is
     monitoring that interface.
   - Checks TCP reachability to `<target>:<ssh_port>`.
   - Confirms live Aegis API and all three collectors (`auth_reader`,
     `suricata_reader`, `engine`) are healthy.
   - Checks SSH key auth, local vs target UTC clock skew (default limit
     `5.0s`, configurable via `--max-clock-skew`), timezone offset
     compatibility, and `AEGIS_HOST_ALIASES` vs remote `hostname`.
2. **Secure hidden credential prompt (once at startup):**
   - Prompts once via `getpass` for legitimate `sudo` and `su` passwords.
   - Kept strictly in memory for the run, cleared in `finally`, never placed in
     command-line args, environment variables, temp files, logs, or JSON reports.
3. **Timed stages with zero mid-stage manual prompts:**
   - Stage 1: bounded Nmap scan (`--top-ports 25`) → `recon_only`.
   - Stage 2: exactly 5 intentional invalid SSH rejections (single generated
     marker, no wordlists) → `recon_to_bruteforce`.
   - Stage 3: key-based SSH + `sudo -S whoami` → `recon_to_access`,
     `brute_force_privesc`.
   - Stage 4: separate SSH session + PTY `su <account> -c whoami` →
     `privesc_via_user_switch`.
4. **Automatic API verification & diagnostic report:**
   - Verifies only **fresh** evidence and incident IDs via `127.0.0.1`.
   - Recognizes and reports legitimately suppressed `recon_only` incidents.
   - On any unverified rule, automatically prints a credential-free diagnostic
     report showing observed/expected sources, normalized hosts, event counts,
     stage time differences (flagging clock skew/reversed order or window
     overflow), matched/missing conditions, and preflight clock details.

### Independent Scenario Execution & Options

```bash
# Run only user switching (without repeating earlier stages):
bash simulate/attack_sim.sh --switch-only

# Run any subset of scenarios (recon, failures, sudo, switch):
bash simulate/attack_sim.sh --scenarios recon,failures
bash simulate/attack_sim.sh --scenarios switch --switch-account root

# Save a sanitized JSON report (no credentials included):
bash simulate/attack_sim.sh --json-report /tmp/aegis-validation.json
```

## Acceptance Checklist (Authorized Lab Evidence)

Five rule checks were recorded as PASS in the 31 December 2026 run:

- [x] `recon_only`: Standalone reconnaissance detected.
- [x] `recon_to_bruteforce`: Recon + repeated failed SSH logins creates `HIGH`.
- [x] `recon_to_access`: Recon + successful SSH login creates `HIGH`.
- [x] `brute_force_privesc`: ≥5 same-account failed logins + login + valid-session `sudo` creates `CRITICAL`.
- [x] `privesc_via_user_switch`: SSH login + valid-session `su` creates `MEDIUM` with source/target accounts.

The standalone reconnaissance record may subsequently be suppressed when fully
contained by a larger incident. Suppression and storage behavior also have
separate automated regression coverage. A live graceful-shutdown check was not
recorded in the supplied final-run evidence.

For any new run, repeat the same checks rather than assuming the prior results.

## Troubleshooting

- **Clock skew failure in preflight:** Sync Metasploitable's clock with Kali's
  UTC clock before retrying; cross-source correlation intentionally rejects
  reversed or >600s-apart timestamps.
- **Suricata interface mismatch:** Restart Suricata with `-i <route_interface>`
  matching the interface printed by the validator preflight.
- **`status: "degraded"` with `auth_reader: "error"`:** Check SSH key
  permissions (`600`), `known_hosts` match, and `AEGIS_SSH_LEGACY_ALGORITHMS=true`
  for Metasploitable 2 OpenSSH.
- **No cross-source matches:** Verify `AEGIS_HOST_ALIASES` maps the Suricata
  `dest_ip` to the hostname recorded in `auth.log`.
