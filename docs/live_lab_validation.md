# Aegis v1.1 — Live Laboratory Validation Guide

This guide covers validating Aegis v1.1 in the authorized **Kali Linux +
Metasploitable 2** laboratory environment. None of the live steps below were
executed during Windows development.

## Status Summary

- **Verified on Windows 11:** Unit/integration tests, offline `--demo` replay,
  atomic JSON storage, Flask API security headers, deterministic narration, and
  mocked collector tests.
- **Pending Kali Linux validation:** Real SSH `auth.log` streaming, live
  Suricata `fast.log` watching, end-to-end lab clock alignment, and live
  shutdown behavior.

## Prerequisites

- Isolated host-only lab network (no internet exposure).
- Python 3.11+ with `venv`.
- Existing SSH key with read access to remote `/var/log/auth.log`.
- Known SSH host key entry in a dedicated `known_hosts` file (do **not**
  disable host key checking).
- Suricata running locally on Kali and writing `/var/log/suricata/fast.log`.
- Synchronized system clocks between Kali and Metasploitable 2 (NTP or manual
  check before testing; skewed clocks break cross-source time windows).

## Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
cp .env.example .env
```

Set the following in `.env` (never commit `.env` or private keys):

- `AEGIS_BIND_HOST=127.0.0.1`
- `AEGIS_PORT=5000`
- `AEGIS_TARGET_HOST=<target-ip>`
- `AEGIS_SSH_USER=<ssh-user>`
- `AEGIS_SSH_KEY_PATH=<path-to-private-key>`
- `AEGIS_SSH_KNOWN_HOSTS=<path-to-known_hosts>`
- `AEGIS_REMOTE_AUTH_LOG_PATH=/var/log/auth.log`
- `AEGIS_SURICATA_LOG_PATH=/var/log/suricata/fast.log`
- `AEGIS_HOST_ALIASES=<target-ip>=<target-hostname>`
- `AEGIS_SSH_LEGACY_ALGORITHMS=true` *(only if required by legacy Metasploitable 2 OpenSSH inside the isolated lab)*
- `AEGIS_OLLAMA_ENABLED=false`

Populate `known_hosts` with the verified target host key before starting Aegis.

## Startup & Health Checks

1. Run automated tests first:
   ```bash
   python -m pytest -v
   ```
2. Start live monitoring:
   ```bash
   python main.py
   ```
3. Verify health and API status:
   ```bash
   curl -s http://127.0.0.1:5000/api/status
   ```
   Confirm `mode` is `"live"`, `status` is `"running"` (not `"degraded"`), and
   `collectors.auth_reader.status`, `collectors.suricata_reader.status`, and
   `collectors.engine.status` are all `"running"`.
4. Open `http://127.0.0.1:5000` and confirm header shows `Live Monitoring`.

## Guided live validation (Kali)

After the collectors and dashboard are running, open a second terminal:

```bash
source .venv-v11/bin/activate  # or activate your project's own virtual environment
bash simulate/attack_sim.sh
```

The guided test reads the existing Aegis configuration, restricts the target to a
directly connected private IPv4 lab address, and requires explicit operator
authorization (press Enter after checking the displayed target; Ctrl+C cancels). It generates exactly five intentional authentication rejections
using one generated invalid test marker (no wordlists or actual passwords
stored), followed by authorized key authentication, sudo, and a distinct
direct user switch. Enter only the legitimate lab passwords when prompted by
sudo or su. Account switching defaults to root; use `--switch-account` for a
different authorized local account. Do not use sudo su for that scenario.

If a legitimate sudo/su command fails, press Enter to retry or type S to skip;
there are at most three operator-initiated command attempts per stage. The next
independent scenario still runs. An incomplete scan or missing normalized
records does not automatically fail the entire run. A host-key or SSH connection
failure, unexpected result from the intentional invalid test, or unavailable API
still stops the run. Actual new incident evidence alone determines PASS.

The report checks new normalized evidence and newly reconstructed incident IDs
through the localhost API, rather than claiming success just because commands
ran. A standalone reconnaissance incident may later become suppressed; the
earlier verified match counts. To test only the fifth detection, pass
`--switch-only`.

For a clean run without deleting earlier evidence, start Aegis with separate
storage outside the repository:

```bash
RUN_DIR=$(mktemp -d "$HOME/aegis-live-final.XXXXXX")
printf 'Live evidence directory: %s\n' "$RUN_DIR"
AEGIS_EVENTS_PATH="$RUN_DIR/events.json" AEGIS_INCIDENTS_PATH="$RUN_DIR/incidents.json" python main.py
```

The live Suricata reader starts at the end of its existing log to avoid
replaying historical alerts into a fresh run.

## Acceptance Checklist (Authorized Lab Evidence)

- [ ] `recon_only`: Standalone `PORT_SCAN` or `SERVICE_PROBE` appears as `MEDIUM`.
- [ ] `recon_to_bruteforce`: Recon + ≥3 failed SSH logins creates `HIGH` and suppresses its underlying `recon_only`.
- [ ] `recon_to_access`: Recon + successful SSH login creates `HIGH` and suppresses its underlying `recon_only`.
- [ ] `brute_force_privesc`: ≥5 failed logins + login + `sudo` by same session account creates `CRITICAL` with accurate failure count and `inferred` sudo attribution.
- [ ] `privesc_via_user_switch`: SSH login + `su` preserves source/target accounts and creates `MEDIUM`.
- [ ] Repeating the same evidence does not duplicate incidents.
- [ ] Dashboard timeline, rationale, limitations, and supporting evidence render cleanly.
- [ ] Stopping with `Ctrl+C` exits cleanly and leaves valid JSON files.

## Troubleshooting

- **`status: "degraded"` with `auth_reader: "error"`:** Check SSH error message
  printed on startup (key permissions `600`, `known_hosts` match, legacy flag
  for Metasploitable 2 OpenSSH).
- **No cross-source matches:** Verify `AEGIS_HOST_ALIASES` maps the Suricata
  `dest_ip` to the hostname recorded in `auth.log`, and verify clock alignment.
- **No Suricata events:** Confirm Suricata is writing new alerts to the exact
  path configured in `AEGIS_SURICATA_LOG_PATH`.
