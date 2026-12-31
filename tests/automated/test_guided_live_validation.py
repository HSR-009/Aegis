"""Regression checks for the final guided live acceptance tool (no network access)."""
from types import SimpleNamespace

import pytest

from narrator.deterministic import generate_deterministic_narrative
from simulate import validate_live as guide


def test_scope_rejects_public_address_before_route_lookup(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("Should not inspect route for a public target")
    monkeypatch.setattr(guide.subprocess, "check_output", forbidden)
    with pytest.raises(guide.ValidationError, match="private"):
        guide.local_source("8.8.8.8")


def test_scope_rejects_routed_target(monkeypatch):
    monkeypatch.setattr(guide.subprocess, "check_output", lambda *a, **kw:
                        '[{"gateway":"192.168.56.1","dev":"eth0","prefsrc":"192.168.56.104"}]')
    with pytest.raises(guide.ValidationError, match="directly"):
        guide.local_source("192.168.56.103")


def test_scope_accepts_direct_lab_target(monkeypatch):
    monkeypatch.setattr(guide.subprocess, "check_output", lambda *a, **kw:
                        '[{"dev":"eth0","prefsrc":"192.168.56.104"}]')
    assert guide.local_source("192.168.56.103") == "192.168.56.104"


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
    with pytest.raises(guide.ValidationError, match="Expected rejection"):
        guide.known_invalid_test(["ssh"], "student@192.168.56.103")
    assert len(calls) == 1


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
    explanation = {"timeline": [
        {"event_type": "SSH_SUCCESS_LOGIN", "user": "student", "timestamp": "2026-12-31T07:08:25"},
        {"event_type": "USER_SWITCH", "target_user": "root", "timestamp": "2026-12-31T07:09:16"},
        {"event_type": "USER_SWITCH", "target_user": "root", "timestamp": "2026-12-31T07:09:33"},
    ]}
    narrative = generate_deterministic_narrative({"chain_id": "privesc_via_user_switch"}, explanation)["narrative"]
    assert "2 user-switch records to root were observed" in narrative


def test_live_reader_starts_at_end_of_existing_log(monkeypatch, tmp_path):
    import threading
    from config import AegisConfig
    import main

    log = tmp_path / "fast.log"
    log.write_text("old alert\n")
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
        guide.authorized_with_retry(lambda: guide.authorized_session(
            cfg, ["ssh"], "student@192.168.56.103", "true"), "sudo")


def test_enter_confirms_start(monkeypatch):
    monkeypatch.setattr("builtins.input", lambda _: "")
    guide.confirm_start()
