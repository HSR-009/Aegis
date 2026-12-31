"""Guided, bounded validation against a single authorized host-only lab VM."""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import tempfile
import time
from urllib.request import ProxyHandler, build_opener

from config import load_config, ConfigError, validate_ssh_user
from engine.reconstruction_engine import get_target_host

RULES = {
    "recon_only": "Standalone reconnaissance",
    "recon_to_bruteforce": "Reconnaissance and SSH failures",
    "recon_to_access": "Reconnaissance followed by SSH access",
    "brute_force_privesc": "SSH failures, login and sudo activity",
    "privesc_via_user_switch": "SSH login and user switching",
}
PRIVATE_NETS = tuple(ipaddress.ip_network(n) for n in
                     ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


class ValidationError(RuntimeError):
    pass


def stage(number, title, instructions):
    print(f"\n{'=' * 64}\n STAGE {number} — {title}\n{'=' * 64}", flush=True)
    print(instructions, flush=True)


def local_source(target):
    """Reject public/indirect targets; this tool is for a directly linked lab."""
    try:
        address = ipaddress.IPv4Address(target)
    except (ValueError, TypeError) as exc:
        raise ValidationError("Set AEGIS_TARGET_HOST to the lab VM's private IPv4 address.") from exc
    if not any(address in network for network in PRIVATE_NETS):
        raise ValidationError("Only a private IPv4 lab target is supported.")
    routes = json.loads(subprocess.check_output(
        ["ip", "-j", "route", "get", str(address)], text=True, timeout=5))
    route = routes[0]
    source = route.get("prefsrc") or route.get("src")
    if route.get("gateway") or route.get("dev") == "lo" or not source or source == target:
        raise ValidationError("Target must be directly reachable on the isolated lab network.")
    return source


class Api:
    def __init__(self, port):
        self.base = f"http://127.0.0.1:{port}"
        self.opener = build_opener(ProxyHandler({}))

    def get(self, path):
        with self.opener.open(self.base + "/api/" + path, timeout=5) as response:
            return json.load(response)

    def rows(self, path):
        result = []
        for offset in range(0, 5000, 500):
            page = self.get(f"{path}?limit=500&offset={offset}")
            result.extend(page)
            if len(page) < 500:
                return result
        raise ValidationError("Too much history for a reliable run; use fresh test storage.")

    def healthy(self):
        status = self.get("status")
        if (status.get("mode") != "live" or status.get("status") != "running"
            or any(status.get("collectors", {}).get(name, {}).get("status") != "running"
                   for name in ("auth_reader", "suricata_reader", "engine"))):
            raise ValidationError("Live Aegis and all three collectors must be running.")
        return status


def wait_for(check, timeout, label):
    print(f"  Waiting for Aegis: {label}...", flush=True)
    deadline = time.monotonic() + timeout
    while True:
        result = check()
        if result:
            return result
        if time.monotonic() >= deadline:
            return None
        time.sleep(2)


def ssh_base(cfg):
    cmd = ["ssh", "-F", "/dev/null", "-p", str(cfg.ssh_port),
           "-o", "StrictHostKeyChecking=yes",
           "-o", f"ConnectTimeout={cfg.ssh_connect_timeout}",
           "-o", "ConnectionAttempts=1",
           "-o", "ControlMaster=no"]
    if cfg.ssh_known_hosts_path:
        cmd += ["-o", f"UserKnownHostsFile={cfg.ssh_known_hosts_path}"]
    if cfg.ssh_legacy_algorithms:
        cmd += ["-o", "HostKeyAlgorithms=+ssh-rsa",
                "-o", "PubkeyAcceptedAlgorithms=+ssh-rsa"]
    return cmd


def known_invalid_test(base, destination):
    """Exactly five intentionally invalid attempts, never a credential search."""
    # One generated non-secret test marker, not a password list or guessed credential.
    with tempfile.TemporaryDirectory(prefix="aegis-invalid-") as tmp:
        helper = Path(tmp) / "askpass"
        helper.write_text('#!/bin/sh\nprintf "%s\\n" "$AEGIS_INVALID_TEST_VALUE"\n')
        helper.chmod(0o700)
        env = dict(os.environ, SSH_ASKPASS=str(helper), SSH_ASKPASS_REQUIRE="force",
                   DISPLAY="aegis-test", AEGIS_INVALID_TEST_VALUE="aegis-invalid-" + secrets.token_hex(16))
        args = base + ["-o", "BatchMode=no", "-o", "PubkeyAuthentication=no",
                       "-o", "PreferredAuthentications=password",
                       "-o", "NumberOfPasswordPrompts=1", "--", destination, "true"]
        for i in range(1, 6):
            attempt = subprocess.run(args, env=env, stdin=subprocess.DEVNULL,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                     text=True, start_new_session=True, timeout=20)
            if attempt.returncode != 255 or "permission denied" not in attempt.stderr.lower():
                raise ValidationError("Expected rejection did not occur. Stopping; check the lab SSH setup.")
            print(f"  Authentication rejection {i}/5 received.", flush=True)
            time.sleep(2)


def authorized_session(cfg, base, destination, command):
    args = base + ["-tt", "-i", str(cfg.ssh_key_path), "-o", "IdentitiesOnly=yes",
                   "-o", "PreferredAuthentications=publickey", "--", destination, command]
    result = subprocess.run(args).returncode
    if result == 255:
        raise ValidationError("SSH connection or host verification failed. Check the displayed SSH error.")
    return result == 0


def authorized_with_retry(action, label, max_attempts=3):
    """Retry a legitimate, interactive action only at the operator's request."""
    for attempt in range(1, max_attempts + 1):
        if action():
            return True
        print(f"  {label} did not complete successfully (attempt {attempt}/{max_attempts}).", flush=True)
        if attempt == max_attempts:
            break
        while True:
            choice = input("  Press ENTER to retry with your authorized credentials, or S to skip: ").strip().lower()
            if choice in ("", "s"):
                break
            print("  Press ENTER to retry or type S to skip.")
        if choice == "s":
            break
    print(f"  {label} not completed. Continuing; any genuine evidence will still be checked.", flush=True)
    return False


def confirm_start():
    input("Press ENTER to confirm this is your isolated authorized lab and begin (Ctrl+C to cancel): ")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--switch-only", action="store_true", help="Validate only a new login and user switch.")
    parser.add_argument("--switch-account", default="root", help="Authorized destination account (default: root).")
    args = parser.parse_args()
    detected = {}
    completed = False
    expected = ["privesc_via_user_switch"] if args.switch_only else list(RULES)

    try:
        cfg = load_config().validate_live_ssh().validate_live_suricata()
        validate_ssh_user(args.switch_account)
        if args.switch_account == cfg.ssh_user:
            raise ValidationError("Switch destination must differ from the login account.")
        if not cfg.ssh_key_path.is_file():
            raise ValidationError("The configured lab SSH key is missing.")
        for tool in ["ip", "ssh"] + ([] if args.switch_only else ["nmap"]):
            if shutil.which(tool) is None:
                raise ValidationError(f"Required executable not found: {tool}")
        source = local_source(cfg.target_host)
        target = cfg.host_aliases.get(cfg.target_host.lower(), cfg.target_host.lower())
        if target == cfg.target_host:
            raise ValidationError("Configure AEGIS_HOST_ALIASES to map the target IP to its auth.log hostname.")
        api = Api(cfg.port)
        api.healthy()
        destination = f"{cfg.ssh_user}@{cfg.target_host}"
        base = ssh_base(cfg)
        print("\nAEGIS v1.1 | GUIDED LIVE LAB VALIDATION")
        print(f"Target: {cfg.target_host} ({target}) | Source: {source} | Account: {cfg.ssh_user}")
        print(f"Dashboard: {api.base}\nOnly use your own isolated host-only VM. No wordlists, no stored passwords.")
        print("Watch the dashboard as the test runs. Only new evidence counts.")
        print("Ordinary sudo/su failures can be retried or skipped; skipped actions never automatically pass.")
        confirm_start()
        baseline_events = {e["event_id"] for e in api.rows("events")}
        baseline_incidents = {i["id"] for i in api.rows("incidents")}
        timeout = min(45, max(20, cfg.engine_interval_seconds * 2 + 5))

        def fresh_events(event_type, *, account=None):
            return [e for e in api.rows("events")
                    if e.get("event_id") not in baseline_events
                    and e.get("event_type") == event_type
                    and e.get("source_ip") == source
                    and get_target_host(e, cfg.host_aliases) == target
                    and (account is None or e.get("user") == account)]

        def new_incidents():
            api.healthy()
            for item in api.rows("incidents"):
                rule = item.get("chain_id")
                if rule not in expected or rule in detected or item["id"] in baseline_incidents:
                    continue
                if item.get("target_host") != target or item.get("source_ip") != source:
                    continue
                detail = api.get("incidents/" + item["id"])
                evidence = detail.get("events") or []
                if not evidence or any(not e.get("event_id") or e["event_id"] in baseline_events for e in evidence):
                    continue
                if rule in ("brute_force_privesc", "privesc_via_user_switch"):
                    if not any(e.get("event_type") == "SSH_SUCCESS_LOGIN"
                               and e.get("user") == cfg.ssh_user for e in evidence):
                        continue
                if rule == "privesc_via_user_switch":
                    if not any(e.get("event_type") == "USER_SWITCH" and e.get("user") == cfg.ssh_user
                               and e.get("target_user") == args.switch_account for e in evidence):
                        continue
                detected[rule] = item["id"]
                print(f"  PASS: {RULES[rule]} ({item['id']})", flush=True)

        def expect(rules):
            def check():
                new_incidents()
                return all(r in detected for r in rules)
            if not wait_for(check, timeout, ", ".join(RULES[r] for r in rules)):
                print("  Not yet confirmed; see the final report.", flush=True)

        if not args.switch_only:
            stage(1, "Reconnaissance",
                  "A limited service scan generates real Suricata evidence.\n"
                  "Expected: PORT_SCAN or SERVICE_PROBE, then standalone reconnaissance.\n"
                  "The scan runs automatically; watch the event feed.")
            try:
                scan = subprocess.run(["nmap", "-n", "-sT", "-sV", "--top-ports", "25", cfg.target_host], timeout=120)
                if scan.returncode:
                    print("  Scan did not complete successfully; checking available evidence and continuing.")
            except subprocess.TimeoutExpired:
                print("  Scan timed out; checking available evidence and continuing.")
            expect(["recon_only"])
            stage(2, "Controlled authentication failures",
                  "Five intentionally invalid requests will be rejected by SSH.\n"
                  "Expected: five failed SSH records against the SAME account and a high recon/failures incident.\n"
                  "This is automatic. Never enter a real password here.")
            known_invalid_test(base, destination)
            count = lambda: len(fresh_events("SSH_FAILED_LOGIN", account=cfg.ssh_user))
            if not wait_for(lambda: count() >= 5, timeout, "five normalized failed logins"):
                print(f"  Observed {count()}/5 failed authentication records; the critical sequence may remain unverified. Continuing.")
                print("  No extra invalid attempts will be sent automatically.")
            expect(["recon_to_bruteforce"])
            stage(3, "Authorized login and sudo",
                  "The configured key opens an SSH session, then runs sudo whoami.\n"
                  "If sudo prompts, enter YOUR authorized lab account password. Expected output: root.\n"
                  "The session closes automatically; do not start another session in parallel.\n"
                  "Expected: successful SSH login, sudo record, recon/access and critical incident.")
            authorized_with_retry(
                lambda: authorized_session(cfg, base, destination, 'sleep 2; sudo whoami; rc=$?; sleep 2; exit "$rc"'),
                "Authorized sudo")
            expect(["recon_to_access", "brute_force_privesc"])
            time.sleep(2)

        stage(4 if not args.switch_only else 1, "Authorized user switch",
              f"A separate SSH session authenticates as {cfg.ssh_user}, then directly switches to {args.switch_account}.\n"
              f"When prompted by su, enter the authorized password for {args.switch_account}.\n"
              f"Expected whoami output: {args.switch_account}. Do NOT use sudo su; that changes the source account.\n"
              "Both shells close automatically. Expected: SSH login and user-switch incident.")
        authorized_with_retry(
            lambda: authorized_session(cfg, base, destination, f'sleep 2; su {args.switch_account} -c whoami; rc=$?; sleep 2; exit "$rc"'),
            "Authorized user switch")
        expect(["privesc_via_user_switch"])
        new_incidents()
        completed = True
    except (ValidationError, ConfigError, OSError, ValueError, subprocess.SubprocessError, EOFError) as exc:
        print(f"\nStopped: {exc}", flush=True)
    except KeyboardInterrupt:
        print("\nCancelled by operator.", flush=True)
    print("\n" + "=" * 64 + "\n AEGIS | LIVE VALIDATION REPORT\n" + "=" * 64)
    for rule in expected:
        print(f" {'PASS' if rule in detected else 'NOT VERIFIED':12} {RULES[rule]}")
    print(f"\n{len(detected)}/{len(expected)} rules verified in this run.")
    print("Standalone reconnaissance may later be suppressed by a larger chain; an earlier verified match still counts.")
    print("Review the actual evidence in the dashboard. No log or event files were deleted.")
    return 0 if completed and len(detected) == len(expected) else 1


if __name__ == "__main__":
    raise SystemExit(main())
