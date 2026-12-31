"""Automated tests for the upgraded Aegis v1.1 live lab validation toolkit (no network)."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from config import AegisConfig
from narrator.deterministic import generate_deterministic_narrative
from simulate import validate_live as guide


# ---------------------------------------------------------------------------
# Route, interface, and Suricata preflight checks
# ---------------------------------------------------------------------------


def test_scope_rejects_public_address_before_route_lookup(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("Should not inspect route for a public target")

    monkeypatch.setattr(guide.subprocess, "check_output", forbidden)
    with pytest.raises(guide.ValidationError, match="private"):
        guide.local_source("8.8.8.8")


def test_scope_rejects_routed_target(monkeypatch):
    monkeypatch.setattr(
        guide.subprocess,
        "check_output",
        lambda *a, **kw: '[{"gateway":"192.168.56.1","dev":"eth0","prefsrc":"192.168.56.104"}]',
    )
    with pytest.raises(guide.ValidationError, match="directly"):
        guide.local_source("192.168.56.103")


def test_local_route_info_returns_source_and_interface(monkeypatch):
    monkeypatch.setattr(
        guide.subprocess,
        "check_output",
        lambda *a, **kw: '[{"dev":"vboxnet0","prefsrc":"192.168.56.104"}]',
    )
    info = guide.local_route_info("192.168.56.103")
    assert info.source_ip == "192.168.56.104"
    assert info.interface == "vboxnet0"


def test_suricata_interface_check_passes_and_fails_accurately(monkeypatch, tmp_path):
    log = tmp_path / "fast.log"
    log.write_text("", encoding="utf-8")

    # Monitoring correct interface
    monkeypatch.setattr(
        guide.subprocess,
        "check_output",
        lambda *a, **kw: "/usr/bin/suricata -c /etc/suricata/suricata.yaml -i vboxnet0\n",
    )
    assert guide.check_suricata_interface("vboxnet0", suricata_log_path=log) == []

    # Monitoring wrong interface
    monkeypatch.setattr(
        guide.subprocess,
        "check_output",
        lambda *a, **kw: "/usr/bin/suricata --af-packet=eth0\n",
    )
    with pytest.raises(guide.ValidationError, match="vboxnet0"):
        guide.check_suricata_interface("vboxnet0", suricata_log_path=log)

    # Not running
    monkeypatch.setattr(
        guide.subprocess,
        "check_output",
        lambda *a, **kw: "python3 main.py\n",
    )
    with pytest.raises(guide.ValidationError, match="No running Suricata"):
        guide.check_suricata_interface("vboxnet0", suricata_log_path=log)


def test_clock_and_timezone_preflight_detects_skew_and_tz_mismatch(monkeypatch, tmp_path):
    key = tmp_path / "key"
    key.write_text("dummy", encoding="utf-8")
    cfg = AegisConfig(
        target_host="192.168.56.103",
        ssh_user="msfadmin",
        ssh_key_path=key,
        host_aliases={"192.168.56.103": "metasploitable"},
    )
    monkeypatch.setattr(guide, "_local_tz_offset_str", lambda: "-0500")
    monkeypatch.setattr(guide.time, "time", lambda: 1000.0)

    # Synchronized clock & matching timezone -> ok
    monkeypatch.setattr(
        guide.subprocess,
        "run",
        lambda *a, **kw: SimpleNamespace(
            returncode=0, stdout="1000.5\n-0500\nmetasploitable\n", stderr=""
        ),
    )
    ok_res = guide.check_clock_and_timezone(cfg, ["ssh"], "msfadmin@192.168.56.103")
    assert ok_res.ok is True
    assert abs(ok_res.skew_seconds) <= 1.0

    # Large ~6634s skew (reproducing the live lab failure) -> fails clearly
    monkeypatch.setattr(
        guide.subprocess,
        "run",
        lambda *a, **kw: SimpleNamespace(
            returncode=0, stdout=f"{1000.0 - 6634.0}\n-0500\nmetasploitable\n", stderr=""
        ),
    )
    skew_res = guide.check_clock_and_timezone(cfg, ["ssh"], "msfadmin@192.168.56.103")
    assert skew_res.ok is False
    assert any("6634" in issue for issue in skew_res.issues)


# ---------------------------------------------------------------------------
# Scenario selection & credential safety
# ---------------------------------------------------------------------------


def test_parse_scenarios_and_expected_rules():
    assert guide.parse_scenarios(None) == ["recon", "failures", "sudo", "switch"]
    assert guide.parse_scenarios("switch, recon") == ["recon", "switch"]
    assert guide.parse_scenarios(None, switch_only=True) == ["switch"]
    assert guide.expected_rules_for_scenarios(["recon", "failures", "sudo", "switch"]) == list(guide.RULES)
    assert guide.expected_rules_for_scenarios(["switch"]) == ["privesc_via_user_switch"]
    assert guide.expected_rules_for_scenarios(["failures"]) == []

    with pytest.raises(guide.ValidationError, match="Unknown scenario"):
        guide.parse_scenarios("bogus")


def test_sudo_over_ssh_passes_password_via_stdin_only(monkeypatch, tmp_path):
    key = tmp_path / "key"
    key.write_text("dummy", encoding="utf-8")
    cfg = AegisConfig(
        target_host="192.168.56.103",
        ssh_user="msfadmin",
        ssh_key_path=key,
    )
    captured = {}

    def fake_run(args, **kwargs):
        captured["args"] = args
        captured["kwargs"] = kwargs
        return SimpleNamespace(returncode=0, stdout="root\n", stderr="")

    monkeypatch.setattr(guide.subprocess, "run", fake_run)
    secret_marker = "unit-test-only-marker-123"
    assert guide.run_sudo_over_ssh(cfg, ["ssh"], "msfadmin@192.168.56.103", secret_marker) is True
    assert secret_marker not in " ".join(captured["args"])
    assert captured["kwargs"]["input"] == secret_marker + "\n"


def test_invalid_test_is_bounded_and_one_fixed_value(monkeypatch):
    calls = []

    def reject(cmd, **kwargs):
        calls.append((cmd, kwargs["env"]["AEGIS_INVALID_TEST_VALUE"]))
        return SimpleNamespace(returncode=255, stderr="Permission denied (password).")

    monkeypatch.setattr(guide.subprocess, "run", reject)
    monkeypatch.setattr(guide.time, "sleep", lambda _: None)
    guide.known_invalid_test(["ssh"], "student@192.168.56.103")
    assert len(calls) == 5
    assert len({value for _, value in calls}) == 1
    assert all("NumberOfPasswordPrompts=1" in cmd for cmd, _ in calls)


def test_invalid_test_stops_on_unexpected_success(monkeypatch):
    calls = []

    def unexpected(cmd, **kwargs):
        calls.append(cmd)
        return SimpleNamespace(returncode=0, stderr="")

    monkeypatch.setattr(guide.subprocess, "run", unexpected)
    with pytest.raises(guide.ValidationError, match="Expected SSH rejection"):
        guide.known_invalid_test(["ssh"], "student@192.168.56.103")
    assert len(calls) == 1


# ---------------------------------------------------------------------------
# Diagnostic report accuracy (reproducing real live 3/5 clock skew scenario)
# ---------------------------------------------------------------------------


def test_diagnostic_report_identifies_live_clock_skew_root_cause():
    fresh_events = [
        {"event_id": "e1", "timestamp": "2026-12-31T11:18:29.245893", "event_type": "PORT_SCAN", "source_ip": "192.168.56.104", "host": "192.168.56.103", "dest_ip": "192.168.56.103"},
        {"event_id": "e2", "timestamp": "2026-12-31T09:27:55", "event_type": "SSH_FAILED_LOGIN", "source_ip": "192.168.56.104", "host": "metasploitable", "dest_ip": None},
        {"event_id": "e3", "timestamp": "2026-12-31T09:27:59", "event_type": "SSH_FAILED_LOGIN", "source_ip": "192.168.56.104", "host": "metasploitable", "dest_ip": None},
        {"event_id": "e4", "timestamp": "2026-12-31T09:28:03", "event_type": "SSH_FAILED_LOGIN", "source_ip": "192.168.56.104", "host": "metasploitable", "dest_ip": None},
        {"event_id": "e5", "timestamp": "2026-12-31T09:28:07", "event_type": "SSH_FAILED_LOGIN", "source_ip": "192.168.56.104", "host": "metasploitable", "dest_ip": None},
        {"event_id": "e6", "timestamp": "2026-12-31T09:28:12", "event_type": "SSH_FAILED_LOGIN", "source_ip": "192.168.56.104", "host": "metasploitable", "dest_ip": None},
        {"event_id": "e7", "timestamp": "2026-12-31T09:28:41", "event_type": "SSH_SUCCESS_LOGIN", "source_ip": "192.168.56.104", "host": "metasploitable", "dest_ip": None},
        {"event_id": "e8", "timestamp": "2026-12-31T09:29:00", "event_type": "SUDO_EXECUTION", "source_ip": "192.168.56.104", "host": "metasploitable", "dest_ip": None},
    ]
    report = guide.build_diagnostic_report(
        expected_rules=list(guide.RULES),
        detected={
            "recon_only": "inc_1",
            "brute_force_privesc": "inc_2",
            "privesc_via_user_switch": "inc_3",
        },
        fresh_events=fresh_events,
        expected_source="192.168.56.104",
        expected_target="metasploitable",
        host_aliases={"192.168.56.103": "metasploitable"},
    )
    assert report["event_counts"]["PORT_SCAN"] == 1
    assert report["event_counts"]["SSH_FAILED_LOGIN"] == 5
    assert report["normalized_hosts_observed"] == ["metasploitable"]
    assert report["time_differences"]["recon_to_first_failure_seconds"] == pytest.approx(-6634.246, abs=0.01)
    by_rule = {item["rule_id"]: item for item in report["unverified_rules"]}
    assert "clock_skew_or_reversed_order" in by_rule["recon_to_bruteforce"]["reasons"]
    assert "clock_skew_or_reversed_order" in by_rule["recon_to_access"]["reasons"]
    formatted = guide.format_diagnostic_report(report)
    assert "DIAGNOSTIC REPORT" in formatted
    assert "clock_skew_or_reversed_order" in formatted


# ---------------------------------------------------------------------------
# End-to-end mocked main() integration (success, preflight fail, partial fail)
# ---------------------------------------------------------------------------


def test_main_success_path_verifies_all_five_including_suppressed_recon(
    monkeypatch, tmp_path, capsys
):
    key = tmp_path / "key"
    key.write_text("dummy", encoding="utf-8")
    fast_log = tmp_path / "fast.log"
    fast_log.write_text("", encoding="utf-8")
    report_path = tmp_path / "report.json"

    cfg = AegisConfig(
        target_host="192.168.56.103",
        ssh_user="msfadmin",
        ssh_key_path=key,
        suricata_log_path=fast_log,
        host_aliases={"192.168.56.103": "metasploitable"},
        engine_interval_seconds=1,
    )

    events_state = [
        {"event_id": "e1", "event_type": "PORT_SCAN", "timestamp": "2026-12-31T10:00:00", "source_ip": "192.168.56.104", "host": "192.168.56.103", "dest_ip": "192.168.56.103"},
        *[
            {"event_id": f"ef{i}", "event_type": "SSH_FAILED_LOGIN", "timestamp": f"2026-12-31T10:00:1{i}", "source_ip": "192.168.56.104", "host": "metasploitable", "user": "msfadmin"}
            for i in range(5)
        ],
        {"event_id": "el1", "event_type": "SSH_SUCCESS_LOGIN", "timestamp": "2026-12-31T10:00:25", "source_ip": "192.168.56.104", "host": "metasploitable", "user": "msfadmin"},
        {"event_id": "es1", "event_type": "SUDO_EXECUTION", "timestamp": "2026-12-31T10:00:35", "source_ip": "192.168.56.104", "host": "metasploitable", "user": "msfadmin", "target_user": "root"},
        {"event_id": "el2", "event_type": "SSH_SUCCESS_LOGIN", "timestamp": "2026-12-31T10:00:50", "source_ip": "192.168.56.104", "host": "metasploitable", "user": "msfadmin"},
        {"event_id": "eu1", "event_type": "USER_SWITCH", "timestamp": "2026-12-31T10:01:00", "source_ip": "192.168.56.104", "host": "metasploitable", "user": "msfadmin", "target_user": "root"},
    ]
    incidents_state = {
        "inc_recon": {"id": "inc_recon", "chain_id": "recon_only", "source_ip": "192.168.56.104", "target_host": "metasploitable", "suppressed": True, "suppressed_by": ["inc_r2bf"], "events": [events_state[0]]},
        "inc_r2bf": {"id": "inc_r2bf", "chain_id": "recon_to_bruteforce", "source_ip": "192.168.56.104", "target_host": "metasploitable", "events": events_state[:6]},
        "inc_r2a": {"id": "inc_r2a", "chain_id": "recon_to_access", "source_ip": "192.168.56.104", "target_host": "metasploitable", "events": [events_state[0], events_state[6]]},
        "inc_bf": {"id": "inc_bf", "chain_id": "brute_force_privesc", "source_ip": "192.168.56.104", "target_host": "metasploitable", "events": events_state[1:8]},
        "inc_sw": {"id": "inc_sw", "chain_id": "privesc_via_user_switch", "source_ip": "192.168.56.104", "target_host": "metasploitable", "events": events_state[8:]},
    }
    first_call = {"done": False}

    class FakeApi:
        def __init__(self, port):
            pass

        def healthy(self):
            return {"mode": "live", "status": "running"}

        def rows(self, path):
            if not first_call["done"]:
                if path == "incidents":
                    first_call["done"] = True
                return []
            if path == "events":
                return events_state
            return list(incidents_state.values())

        def get(self, path):
            return incidents_state[path.split("/", 1)[1]]

    monkeypatch.setattr(guide, "load_config", lambda: cfg)
    monkeypatch.setattr(guide.shutil, "which", lambda tool: f"/usr/bin/{tool}")
    monkeypatch.setattr(guide, "local_route_info", lambda t: guide.RouteInfo("192.168.56.104", "vboxnet0"))
    monkeypatch.setattr(guide, "check_suricata_interface", lambda *a, **kw: [])
    monkeypatch.setattr(guide, "check_target_reachable", lambda *a, **kw: None)
    monkeypatch.setattr(
        guide,
        "check_clock_and_timezone",
        lambda *a, **kw: guide.ClockCheckResult("2026-12-31T10:00:00+00:00", "2026-12-31T10:00:00+00:00", "+0000", "+0000", "metasploitable", 0.2, 0.01, True, [], []),
    )
    monkeypatch.setattr(guide, "Api", FakeApi)
    monkeypatch.setattr(guide, "confirm_start", lambda: None)
    monkeypatch.setattr(
        guide,
        "collect_lab_credentials",
        lambda *a, **kw: {"sudo_password": "hidden-pw-never-logged", "switch_password": "hidden-su-never-logged"},
    )
    monkeypatch.setattr(guide.subprocess, "run", lambda *a, **kw: SimpleNamespace(returncode=0))
    monkeypatch.setattr(guide, "known_invalid_test", lambda *a, **kw: None)
    monkeypatch.setattr(guide, "run_sudo_over_ssh", lambda *a, **kw: True)
    monkeypatch.setattr(guide, "run_su_over_ssh", lambda *a, **kw: True)
    monkeypatch.setattr(guide.time, "sleep", lambda _: None)

    rc = guide.main(["--json-report", str(report_path)])
    out = capsys.readouterr().out
    assert rc == 0
    assert "5/5 expected rules verified" in out
    assert "suppressed by inc_r2bf" in out
    assert "hidden-pw-never-logged" not in out
    assert "hidden-su-never-logged" not in out
    saved = report_path.read_text(encoding="utf-8")
    assert "hidden-pw-never-logged" not in saved
    assert "hidden-su-never-logged" not in saved


def test_main_aborts_before_stages_when_clock_skew_fails(monkeypatch, tmp_path, capsys):
    key = tmp_path / "key"
    key.write_text("dummy", encoding="utf-8")
    fast_log = tmp_path / "fast.log"
    fast_log.write_text("", encoding="utf-8")
    cfg = AegisConfig(
        target_host="192.168.56.103",
        ssh_user="msfadmin",
        ssh_key_path=key,
        suricata_log_path=fast_log,
        host_aliases={"192.168.56.103": "metasploitable"},
    )
    class FakeApi:
        def __init__(self, port):
            pass
        def healthy(self):
            return {"mode": "live", "status": "running"}

    monkeypatch.setattr(guide, "load_config", lambda: cfg)
    monkeypatch.setattr(guide.shutil, "which", lambda tool: f"/usr/bin/{tool}")
    monkeypatch.setattr(guide, "local_route_info", lambda t: guide.RouteInfo("192.168.56.104", "vboxnet0"))
    monkeypatch.setattr(guide, "check_suricata_interface", lambda *a, **kw: [])
    monkeypatch.setattr(guide, "check_target_reachable", lambda *a, **kw: None)
    monkeypatch.setattr(guide, "Api", FakeApi)
    monkeypatch.setattr(
        guide,
        "check_clock_and_timezone",
        lambda *a, **kw: guide.ClockCheckResult("2026-12-31T16:18:00+00:00", "2026-12-31T14:27:26+00:00", "-0500", "-0500", "metasploitable", -6634.0, 0.01, False, [], ["Target clock is 6634.0s behind local clock."]),
    )
    monkeypatch.setattr(guide, "collect_lab_credentials", lambda *a, **kw: pytest.fail("Should not prompt after failed preflight"))

    rc = guide.main([])
    out = capsys.readouterr().out
    assert rc == 1
    assert "6634.0s behind" in out


# ---------------------------------------------------------------------------
# Preserved existing tests
# ---------------------------------------------------------------------------


def test_multi_sudo_narrative_uses_individual_times_and_targets():
    explanation = {
        "timeline": [
            {"event_type": "SSH_FAILED_LOGIN", "user": "student", "timestamp": "2026-12-31T07:08:24"},
            {"event_type": "SSH_SUCCESS_LOGIN", "user": "student", "timestamp": "2026-12-31T07:08:25"},
            {"event_type": "SUDO_EXECUTION", "target_user": "root", "timestamp": "2026-12-31T07:09:16"},
            {"event_type": "SUDO_EXECUTION", "target_user": "operator", "timestamp": "2026-12-31T07:09:33"},
        ]
    }
    narrative = generate_deterministic_narrative({"chain_id": "brute_force_privesc"}, explanation)["narrative"]
    assert "51 seconds later, the first of two sudo records targeting root was recorded." in narrative
    assert "Seventeen seconds later, another sudo record targeting operator was recorded." in narrative


def test_multiple_switch_records_have_plural_verb():
    explanation = {
        "timeline": [
            {"event_type": "SSH_SUCCESS_LOGIN", "user": "student", "timestamp": "2026-12-31T07:08:25"},
            {"event_type": "USER_SWITCH", "target_user": "root", "timestamp": "2026-12-31T07:09:16"},
            {"event_type": "USER_SWITCH", "target_user": "root", "timestamp": "2026-12-31T07:09:33"},
        ]
    }
    narrative = generate_deterministic_narrative({"chain_id": "privesc_via_user_switch"}, explanation)["narrative"]
    assert "2 user-switch records to root were observed" in narrative


def test_live_reader_starts_at_end_of_existing_log(monkeypatch, tmp_path):
    import threading
    import main

    log = tmp_path / "fast.log"
    log.write_text("old alert\n", encoding="utf-8")
    observer = SimpleNamespace(stop=lambda: None, join=lambda **kw: None)
    calls = []

    def start(path, callback, **kwargs):
        calls.append((path, kwargs))
        return observer

    monkeypatch.setattr(main, "start_suricata_reader", start)
    stopped = threading.Event()
    stopped.set()
    main.run_suricata_reader(AegisConfig(suricata_log_path=log), stop_event=stopped)
    assert calls == [(log, {"start_at_end": True})]


def test_authorized_retry_after_operator_mistake(monkeypatch):
    responses = iter([False, True])
    monkeypatch.setattr("builtins.input", lambda _: "")
    assert guide.authorized_with_retry(lambda: next(responses), "sudo") is True


def test_authorized_skip_after_failure(monkeypatch):
    calls = []
    monkeypatch.setattr("builtins.input", lambda _: "s")

    def action():
        calls.append(1)
        return False

    assert guide.authorized_with_retry(action, "su") is False
    assert len(calls) == 1


def test_authorized_retry_is_bounded(monkeypatch):
    calls = []
    monkeypatch.setattr("builtins.input", lambda _: "")

    def action():
        calls.append(1)
        return False

    assert guide.authorized_with_retry(action, "sudo") is False
    assert len(calls) == 3


def test_ssh_transport_failure_is_not_retried(monkeypatch):
    monkeypatch.setattr(guide.subprocess, "run", lambda *args, **kwargs: SimpleNamespace(returncode=255))
    cfg = SimpleNamespace(ssh_key_path="/tmp/test-key")

    def forbidden(_):
        pytest.fail("Should not offer password retry after an SSH transport failure")

    monkeypatch.setattr("builtins.input", forbidden)
    with pytest.raises(guide.ValidationError, match="SSH connection or host verification failed"):
        guide.authorized_with_retry(
            lambda: guide.authorized_session(cfg, ["ssh"], "student@192.168.56.103", "true"),
            "sudo",
        )


def test_enter_confirms_start(monkeypatch):
    monkeypatch.setattr("builtins.input", lambda _: "")
    guide.confirm_start()
