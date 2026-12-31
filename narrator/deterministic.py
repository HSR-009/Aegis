"""Deterministic, offline, evidence-based incident narrative generator.

Never calls Ollama or any external service. Uses natural analyst-oriented
grammar, accurate singular/plural forms, and honest interval calculations
without claiming malicious intent, compromise, exploitation, or confidence.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Mapping, Optional

from engine.explainability import build_incident_explanation
from engine.time_utils import parse_timestamp_compat, to_comparable_timestamp

_NUMBER_WORDS = {
    0: "zero",
    1: "one",
    2: "two",
    3: "three",
    4: "four",
    5: "five",
    6: "six",
    7: "seven",
    8: "eight",
    9: "nine",
    10: "ten",
    11: "eleven",
    12: "twelve",
    13: "thirteen",
    14: "fourteen",
    15: "fifteen",
    16: "sixteen",
    17: "seventeen",
    18: "eighteen",
    19: "nineteen",
    20: "twenty",
}


def _count_word(n: int, *, capitalize: bool = False) -> str:
    text = _NUMBER_WORDS.get(n, str(n))
    return text.capitalize() if capitalize else text


def _plural(n: int, singular: str, plural: Optional[str] = None) -> str:
    return singular if n == 1 else (plural or f"{singular}s")


def _parse_dt(iso_ts: Optional[str]) -> Optional[datetime]:
    if not iso_ts:
        return None
    try:
        return parse_timestamp_compat(iso_ts)
    except (TypeError, ValueError):
        return None


def _fmt_time(iso_ts: Optional[str]) -> str:
    dt = _parse_dt(iso_ts)
    if dt is None:
        return "an unknown time"
    return dt.strftime("%H:%M:%S")


def _fmt_duration(seconds: float) -> str:
    if seconds < 0:
        seconds = 0.0
    if abs(seconds - 1.0) < 1e-9:
        return "1 second"
    if abs(seconds - round(seconds)) < 1e-9:
        return f"{int(round(seconds))} seconds"
    return f"{seconds:.1f} seconds"


def _gap_phrase(prev_iso: Optional[str], next_iso: Optional[str], *, capitalize: bool = False) -> str:
    t1 = _parse_dt(prev_iso)
    t2 = _parse_dt(next_iso)
    if t1 is None or t2 is None or (t1.tzinfo is None) != (t2.tzinfo is None):
        return "Subsequently" if capitalize else "subsequently"
    c1 = to_comparable_timestamp(t1)
    c2 = to_comparable_timestamp(t2)
    delta = (c2 - c1).total_seconds()
    if delta == 0:
        return "At the same recorded timestamp" if capitalize else "at the same recorded timestamp"
    if delta < 0:
        return "Subsequently" if capitalize else "subsequently"
    dur = _fmt_duration(delta)
    if capitalize and int(round(delta)) in _NUMBER_WORDS and abs(delta - round(delta)) < 1e-9:
        dur = f"{_count_word(int(round(delta)), capitalize=True)} {_plural(int(round(delta)), 'second')}"
    return f"{dur} later" if not capitalize else f"{dur} later"


def _fmt_accounts(accounts: list[str], fallback: str = "an unspecified account") -> str:
    if not accounts:
        return fallback
    if len(accounts) == 1:
        return f"account {accounts[0]}"
    if len(accounts) == 2:
        return f"accounts {accounts[0]} and {accounts[1]}"
    return "accounts " + ", ".join(accounts[:-1]) + f", and {accounts[-1]}"


def _source_phrase(explanation: Mapping[str, Any]) -> str:
    sources = explanation.get("source_addresses") or []
    if not sources:
        return "an unknown source address"
    if len(sources) == 1:
        return sources[0]
    return ", ".join(sources[:-1]) + f" and {sources[-1]}"


def _target_phrase(explanation: Mapping[str, Any]) -> str:
    target = explanation.get("target_host")
    return f" on {target}" if target else ""


def _events_of_type(explanation: Mapping[str, Any], event_type: str) -> list[dict[str, Any]]:
    return [
        e for e in explanation.get("timeline", []) if e.get("event_type") == event_type
    ]


def _human_recon_phrase(recon_events: list[dict[str, Any]]) -> str:
    scans = sum(1 for e in recon_events if e.get("event_type") == "PORT_SCAN")
    probes = sum(1 for e in recon_events if e.get("event_type") == "SERVICE_PROBE")
    parts = []
    if scans:
        parts.append(f"{_count_word(scans)} port {_plural(scans, 'scan alert', 'scan alerts')}")
    if probes:
        parts.append(f"{_count_word(probes)} service {_plural(probes, 'probe alert', 'probe alerts')}")
    return " and ".join(parts) if parts else "reconnaissance activity"


def _build_rationale(incident: Mapping[str, Any], explanation: Mapping[str, Any]) -> str:
    chain_id = str(incident.get("chain_id") or "")
    matched = explanation.get("matched_conditions") or []
    dur = _fmt_duration(float(explanation.get("duration_seconds") or 0.0))
    window_seconds = int(incident.get("window_seconds") or 0)
    window_str = f"{window_seconds}-second correlation window" if window_seconds else "configured correlation window"

    if chain_id == "brute_force_privesc" and matched:
        fail_cond = matched[0]
        req = int(fail_cond.get("required_count", 5))
        obs = int(fail_cond.get("observed_count", req))
        verb = "exceeded" if obs > req else "met"
        return (
            f"The observed sequence {verb} the configured threshold of {_count_word(req)} "
            f"authentication {_plural(req, 'failure')} ({obs} recorded) and completed all "
            f"required stages within {dur}, inside the {window_str}."
        )

    if chain_id == "recon_to_bruteforce" and len(matched) >= 2:
        fail_cond = matched[1]
        req = int(fail_cond.get("required_count", 3))
        obs = int(fail_cond.get("observed_count", req))
        recon_type = matched[0].get("event_type", "reconnaissance")
        verb = "exceeded" if obs > req else "met"
        return (
            f"{recon_type} activity preceded {_count_word(obs)} failed SSH authentication "
            f"{_plural(obs, 'attempt')}, which {verb} the threshold of {_count_word(req)} "
            f"within {dur} (inside the {window_str})."
        )

    if chain_id == "recon_to_access" and len(matched) >= 2:
        recon_type = matched[0].get("event_type", "reconnaissance")
        return (
            f"{recon_type} activity was followed by successful SSH authentication within "
            f"{dur}, satisfying the configured rule inside the {window_str}."
        )

    if chain_id == "privesc_via_user_switch":
        return (
            f"Successful SSH authentication was followed by an associated user-switch "
            f"record within {dur}, satisfying the configured rule inside the {window_str}."
        )

    if chain_id == "recon_only":
        recon_label = matched[0].get("event_type", "reconnaissance") if matched else "reconnaissance"
        return (
            f"Observed {recon_label} evidence satisfied the configured reconnaissance "
            f"detection rule inside the {window_str}."
        )

    return str(explanation.get("rationale") or "")


def _build_limitations(explanation: Mapping[str, Any]) -> list[str]:
    base = list(explanation.get("limitations") or [])
    by_type = (explanation.get("attribution") or {}).get("by_event_type") or {}
    refined: list[str] = []
    for item in base:
        if "One or more privileged events did not record a direct source IP" in item:
            if by_type.get("SUDO_EXECUTION") == "inferred":
                refined.append(
                    "The source associated with sudo activity was inferred from a single matching unexpired session."
                )
            elif by_type.get("USER_SWITCH") == "inferred":
                refined.append(
                    "The source associated with user-switch activity was inferred from a single matching unexpired session."
                )
            else:
                refined.append(item)
        elif "Authentication, sudo, or user-switching records alone" in item:
            refined.append(
                "These records do not establish whether the authentication or privileged activity was unauthorized."
            )
        else:
            refined.append(item)
    return refined


def _render_rule_narrative(
    incident: Mapping[str, Any], explanation: Mapping[str, Any]
) -> tuple[str, str]:
    chain_id = str(incident.get("chain_id") or "")
    start = _fmt_time(explanation.get("start_time"))
    dur_val = float(explanation.get("duration_seconds") or 0.0)
    dur = _fmt_duration(dur_val)
    src = _source_phrase(explanation)
    tgt = _target_phrase(explanation)
    equal_groups = explanation.get("equal_timestamp_groups") or []
    tie_note = (
        " Some supporting records share identical timestamps, so their internal order is not proven by logs alone."
        if equal_groups
        else ""
    )

    if chain_id == "recon_only":
        recon_events = [
            e for e in explanation.get("timeline", [])
            if e.get("event_type") in ("PORT_SCAN", "SERVICE_PROBE")
        ]
        phrase = _human_recon_phrase(recon_events)
        summary = f"{phrase.capitalize()} from {src}{tgt} at {start}."
        narrative = (
            f"At {start}, {phrase} originated from {src}{tgt}. No follow-on "
            f"authentication sequence was correlated with this activity.{tie_note}"
        )
        return summary, narrative

    if chain_id == "recon_to_bruteforce":
        recon_events = [
            e for e in explanation.get("timeline", [])
            if e.get("event_type") in ("PORT_SCAN", "SERVICE_PROBE")
        ]
        fails = _events_of_type(explanation, "SSH_FAILED_LOGIN")
        recon_phrase = _human_recon_phrase(recon_events)
        recon_time = _fmt_time(recon_events[0]["timestamp"]) if recon_events else start
        fail_count = len(fails)
        fail_accts = _fmt_accounts(sorted({e["user"] for e in fails if e.get("user")}))
        gap = _gap_phrase(
            recon_events[-1]["timestamp"] if recon_events else None,
            fails[0]["timestamp"] if fails else None,
        )
        fail_span = ""
        if fail_count > 1 and fails[0].get("timestamp") != fails[-1].get("timestamp"):
            f_start = _parse_dt(fails[0]["timestamp"])
            f_end = _parse_dt(fails[-1]["timestamp"])
            if f_start and f_end and (f_start.tzinfo is None) == (f_end.tzinfo is None):
                fail_span = f" over {_fmt_duration((f_end - f_start).total_seconds())}"
        summary = (
            f"{recon_phrase.capitalize()} followed by {fail_count} failed SSH "
            f"{_plural(fail_count, 'login')} from {src}{tgt}."
        )
        narrative = (
            f"At {recon_time}, {recon_phrase} originated from {src}{tgt}. "
            f"{gap.capitalize()}, {_count_word(fail_count)} failed SSH authentication "
            f"{_plural(fail_count, 'attempt')} targeted {fail_accts}{fail_span}.{tie_note}"
        )
        return summary, narrative

    if chain_id == "recon_to_access":
        recon_events = [
            e for e in explanation.get("timeline", [])
            if e.get("event_type") in ("PORT_SCAN", "SERVICE_PROBE")
        ]
        logins = _events_of_type(explanation, "SSH_SUCCESS_LOGIN")
        recon_phrase = _human_recon_phrase(recon_events)
        recon_time = _fmt_time(recon_events[0]["timestamp"]) if recon_events else start
        login_accts = _fmt_accounts(sorted({e["user"] for e in logins if e.get("user")}))
        gap = _gap_phrase(
            recon_events[-1]["timestamp"] if recon_events else None,
            logins[0]["timestamp"] if logins else None,
        )
        method = logins[0].get("auth_method") if logins else None
        method_clause = f" using {method} authentication" if method else ""
        summary = (
            f"{recon_phrase.capitalize()} followed by successful SSH login for "
            f"{login_accts} from {src}{tgt}."
        )
        narrative = (
            f"At {recon_time}, {recon_phrase} originated from {src}{tgt}. "
            f"{gap.capitalize()}, SSH authentication succeeded for {login_accts}"
            f"{method_clause}. The correlated sequence spanned {dur}.{tie_note}"
        )
        return summary, narrative

    if chain_id == "brute_force_privesc":
        fails = _events_of_type(explanation, "SSH_FAILED_LOGIN")
        logins = _events_of_type(explanation, "SSH_SUCCESS_LOGIN")
        sudos = _events_of_type(explanation, "SUDO_EXECUTION")
        fail_count = len(fails)
        fail_accts = _fmt_accounts(sorted({e["user"] for e in fails if e.get("user")}))
        login_acct = _fmt_accounts(sorted({e["user"] for e in logins if e.get("user")}))
        same_acct = fail_accts == login_acct

        fail_to_login = _gap_phrase(
            fails[-1]["timestamp"] if fails else None,
            logins[0]["timestamp"] if logins else None,
            capitalize=True,
        )
        if fail_to_login.endswith("later"):
            fail_to_login = fail_to_login.replace("later", "after the final failure")

        login_to_sudo = _gap_phrase(
            logins[0]["timestamp"] if logins else None,
            sudos[0]["timestamp"] if sudos else None,
            capitalize=True,
        )
        sudo_targets = sorted({e["target_user"] for e in sudos if e.get("target_user")})
        target_acct = (
            f" targeting {sudo_targets[0]}"
            if len(sudo_targets) == 1
            else (f" targeting {', '.join(sudo_targets)}" if sudo_targets else "")
        )
        sudo_sentence = f"{login_to_sudo}, sudo activity{target_acct} was recorded."
        if len(sudos) > 1:
            first_target = sudos[0].get("target_user")
            first_clause = f" targeting {first_target}" if first_target else ""
            sudo_sentence = (
                f"{login_to_sudo}, the first of {_count_word(len(sudos))} sudo records"
                f"{first_clause} was recorded."
            )
            for previous, current in zip(sudos, sudos[1:]):
                gap = _gap_phrase(previous.get("timestamp"), current.get("timestamp"), capitalize=True)
                target = current.get("target_user")
                clause = f" targeting {target}" if target else ""
                sudo_sentence += f" {gap}, another sudo record{clause} was recorded."
        summary = (
            f"{fail_count} failed SSH {_plural(fail_count, 'attempt')}, login for "
            f"{login_acct}, and {len(sudos)} sudo {_plural(len(sudos), 'record')} from {src}{tgt}."
        )
        login_sentence = (
            f"{fail_to_login}, authentication succeeded."
            if same_acct
            else f"{fail_to_login}, authentication succeeded for {login_acct}."
        )
        narrative = (
            f"{_count_word(fail_count, capitalize=True)} failed SSH authentication "
            f"{_plural(fail_count, 'attempt')} originated from {src} against {fail_accts}{tgt}. "
            f"{login_sentence} {sudo_sentence}{tie_note}"
        )
        return summary, narrative

    if chain_id == "privesc_via_user_switch":
        logins = _events_of_type(explanation, "SSH_SUCCESS_LOGIN")
        switches = _events_of_type(explanation, "USER_SWITCH")
        login_time = _fmt_time(logins[0]["timestamp"]) if logins else start
        acct = _fmt_accounts(sorted({e["user"] for e in logins if e.get("user")}))
        gap = _gap_phrase(
            logins[0]["timestamp"] if logins else None,
            switches[0]["timestamp"] if switches else None,
            capitalize=True,
        )
        targets = sorted({e["target_user"] for e in switches if e.get("target_user")})
        target_clause = (
            f" to {targets[0]}"
            if len(targets) == 1
            else (f" to {', '.join(targets)}" if targets else "")
        )
        summary = (
            f"SSH login for {acct} followed by user-switch activity{target_clause}{tgt}."
        )
        narrative = (
            f"At {login_time}, SSH authentication succeeded for {acct} from {src}{tgt}. "
            f"{gap}, {len(switches)} user-switch {_plural(len(switches), 'record')}"
            f"{target_clause} {'was' if len(switches) == 1 else 'were'} observed.{tie_note}"
        )
        return summary, narrative

    event_total = sum((explanation.get("observed_counts") or {}).values())
    summary = f"Rule '{chain_id}' matched {event_total} {_plural(event_total, 'event')} from {src}{tgt}."
    narrative = (
        f"Between {start} and {_fmt_time(explanation.get('end_time'))}, "
        f"{event_total} supporting {_plural(event_total, 'event')} originated from {src}{tgt}, "
        f"satisfying rule '{chain_id}'.{tie_note}"
    )
    return summary, narrative


def generate_deterministic_narrative(
    incident: Mapping[str, Any],
    explanation: Optional[Mapping[str, Any]] = None,
) -> dict[str, Any]:
    """Generate deterministic summary, narrative, rationale, and limitations."""
    try:
        resolved = (
            explanation
            if explanation is not None
            else build_incident_explanation(incident)
        )
        summary, narrative = _render_rule_narrative(incident, resolved)
        rationale = _build_rationale(incident, resolved)
        limitations = _build_limitations(resolved)
        return {
            "summary": summary,
            "narrative": narrative,
            "rationale": rationale,
            "limitations": limitations,
            "narrative_source": "deterministic",
        }
    except Exception:
        chain_id = str(incident.get("chain_id") or "unknown_rule")
        return {
            "summary": f"Incident matched rule '{chain_id}' (summary fallback).",
            "narrative": (
                f"Structured evidence matched rule '{chain_id}', but detailed "
                "narrative formatting fell back due to incomplete incident fields."
            ),
            "rationale": f"Rule '{chain_id}' matched the recorded correlation evidence.",
            "limitations": [
                "Narrative formatting encountered incomplete evidence fields; inspect supporting events directly."
            ],
            "narrative_source": "deterministic",
        }
