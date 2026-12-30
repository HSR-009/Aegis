"""Deterministic, offline, evidence-based incident narrative generator.

Never calls Ollama or any external service. All statements are populated
directly from verified correlation facts and avoid unsupported claims of
malicious intent, compromise, exploitation, or privilege escalation.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Mapping, Optional

from engine.explainability import build_incident_explanation


def _fmt_time(iso_ts: Optional[str]) -> str:
    if not iso_ts:
        return "an unknown time"
    try:
        return datetime.fromisoformat(iso_ts).strftime("%H:%M:%S")
    except ValueError:
        return str(iso_ts)


def _fmt_duration(seconds: float) -> str:
    if seconds == 1:
        return "1 second"
    if seconds == int(seconds):
        return f"{int(seconds)} seconds"
    return f"{seconds:.1f} seconds"


def _fmt_accounts(accounts: list[str], fallback: str = "an unspecified account") -> str:
    if not accounts:
        return fallback
    if len(accounts) == 1:
        return f"account '{accounts[0]}'"
    return "accounts " + ", ".join(f"'{a}'" for a in accounts)


def _source_clause(explanation: Mapping[str, Any]) -> str:
    sources = explanation.get("source_addresses") or []
    if not sources:
        return "from an unknown source address"
    if len(sources) == 1:
        return f"from {sources[0]}"
    return "from " + ", ".join(sources)


def _target_clause(explanation: Mapping[str, Any]) -> str:
    target = explanation.get("target_host")
    if target:
        return f" targeting {target}"
    return ""


def _origin_note(explanation: Mapping[str, Any], event_type: str) -> str:
    by_type = (explanation.get("attribution") or {}).get("by_event_type") or {}
    origin = by_type.get(event_type)
    if origin == "inferred":
        return " (source association inferred from session context)"
    if origin == "unknown":
        return " (source attribution unknown)"
    return ""


def _events_of_type(explanation: Mapping[str, Any], event_type: str) -> list[dict[str, Any]]:
    return [
        e for e in explanation.get("timeline", []) if e.get("event_type") == event_type
    ]


def _render_rule_narrative(
    incident: Mapping[str, Any], explanation: Mapping[str, Any]
) -> tuple[str, str]:
    chain_id = str(incident.get("chain_id") or "")
    start = _fmt_time(explanation.get("start_time"))
    end = _fmt_time(explanation.get("end_time"))
    dur = _fmt_duration(float(explanation.get("duration_seconds") or 0.0))
    src = _source_clause(explanation)
    tgt = _target_clause(explanation)
    counts = explanation.get("observed_counts") or {}
    equal_groups = explanation.get("equal_timestamp_groups") or []
    tie_note = (
        " Multiple events shared identical timestamps, so internal ordering within "
        "those timestamps is not established by log data alone."
        if equal_groups
        else ""
    )

    if chain_id == "recon_only":
        scan_count = counts.get("PORT_SCAN", 0)
        probe_count = counts.get("SERVICE_PROBE", 0)
        parts = []
        if scan_count:
            parts.append(f"{scan_count} port-scan alert(s)")
        if probe_count:
            parts.append(f"{probe_count} service-probe alert(s)")
        activity = " and ".join(parts) or "reconnaissance activity"
        summary = f"Recorded {activity} {src}{tgt} at {start}."
        narrative = (
            f"At {start}, {activity} were recorded {src}{tgt} (observed span: {dur}). "
            f"This satisfied the configured reconnaissance detection rule."
            f"{tie_note}"
        )
        return summary, narrative

    if chain_id == "recon_to_bruteforce":
        recon_events = [
            e
            for e in explanation.get("timeline", [])
            if e.get("event_type") in ("PORT_SCAN", "SERVICE_PROBE")
        ]
        fails = _events_of_type(explanation, "SSH_FAILED_LOGIN")
        recon_type = recon_events[0]["event_type"] if recon_events else "reconnaissance"
        recon_time = _fmt_time(recon_events[0]["timestamp"]) if recon_events else start
        fail_start = _fmt_time(fails[0]["timestamp"]) if fails else start
        fail_end = _fmt_time(fails[-1]["timestamp"]) if fails else end
        fail_accts = _fmt_accounts(sorted({e["user"] for e in fails if e.get("user")}))
        summary = (
            f"{recon_type} at {recon_time} followed by {len(fails)} failed SSH "
            f"login(s) {src}{tgt}."
        )
        narrative = (
            f"At {recon_time}, {recon_type} activity was recorded {src}{tgt}. "
            f"Between {fail_start} and {fail_end}, {len(fails)} failed SSH authentication "
            f"attempt(s) were recorded for {fail_accts}. The sequence spanned {dur} and "
            f"satisfied the configured rule for reconnaissance followed by repeated SSH "
            f"authentication failures.{tie_note}"
        )
        return summary, narrative

    if chain_id == "recon_to_access":
        recon_events = [
            e
            for e in explanation.get("timeline", [])
            if e.get("event_type") in ("PORT_SCAN", "SERVICE_PROBE")
        ]
        logins = _events_of_type(explanation, "SSH_SUCCESS_LOGIN")
        recon_type = recon_events[0]["event_type"] if recon_events else "reconnaissance"
        recon_time = _fmt_time(recon_events[0]["timestamp"]) if recon_events else start
        login_time = _fmt_time(logins[0]["timestamp"]) if logins else end
        login_accts = _fmt_accounts(sorted({e["user"] for e in logins if e.get("user")}))
        summary = (
            f"{recon_type} at {recon_time} followed by {len(logins)} successful SSH "
            f"login(s) for {login_accts} {src}{tgt}."
        )
        narrative = (
            f"At {recon_time}, {recon_type} activity was recorded {src}{tgt}. "
            f"At {login_time}, successful SSH authentication was recorded for "
            f"{login_accts} ({len(logins)} login event(s) in window). The sequence "
            f"spanned {dur} and satisfied the configured rule for reconnaissance "
            f"followed by successful SSH authentication.{tie_note}"
        )
        return summary, narrative

    if chain_id == "brute_force_privesc":
        fails = _events_of_type(explanation, "SSH_FAILED_LOGIN")
        logins = _events_of_type(explanation, "SSH_SUCCESS_LOGIN")
        sudos = _events_of_type(explanation, "SUDO_EXECUTION")
        fail_start = _fmt_time(fails[0]["timestamp"]) if fails else start
        fail_end = _fmt_time(fails[-1]["timestamp"]) if fails else start
        fail_accts = _fmt_accounts(sorted({e["user"] for e in fails if e.get("user")}))
        login_time = _fmt_time(logins[0]["timestamp"]) if logins else "an unknown time"
        login_acct = _fmt_accounts(sorted({e["user"] for e in logins if e.get("user")}))
        sudo_time = _fmt_time(sudos[0]["timestamp"]) if sudos else end
        sudo_note = _origin_note(explanation, "SUDO_EXECUTION")
        sudo_targets = sorted({e["target_user"] for e in sudos if e.get("target_user")})
        target_acct_clause = (
            f" targeting {', '.join(repr(t) for t in sudo_targets)}"
            if sudo_targets
            else ""
        )
        summary = (
            f"{len(fails)} failed SSH login(s), login for {login_acct}, and "
            f"{len(sudos)} sudo event(s) {src}{tgt} ({dur})."
        )
        narrative = (
            f"Between {fail_start} and {fail_end}, {len(fails)} failed SSH "
            f"authentication attempt(s) were recorded for {fail_accts} {src}{tgt}. "
            f"Authentication succeeded for {login_acct} at {login_time}. "
            f"Associated sudo activity ({len(sudos)} event(s)){target_acct_clause} "
            f"was recorded at {sudo_time}{sudo_note}. The sequence spanned {dur} and "
            f"satisfied the configured rule for repeated authentication failures "
            f"followed by successful authentication and sudo activity.{tie_note}"
        )
        return summary, narrative

    if chain_id == "privesc_via_user_switch":
        logins = _events_of_type(explanation, "SSH_SUCCESS_LOGIN")
        switches = _events_of_type(explanation, "USER_SWITCH")
        login_time = _fmt_time(logins[0]["timestamp"]) if logins else start
        acct = _fmt_accounts(sorted({e["user"] for e in logins if e.get("user")}))
        su_time = _fmt_time(switches[0]["timestamp"]) if switches else end
        su_note = _origin_note(explanation, "USER_SWITCH")
        targets = sorted({e["target_user"] for e in switches if e.get("target_user")})
        target_clause = (
            f" to {', '.join(repr(t) for t in targets)}" if targets else ""
        )
        summary = (
            f"SSH login for {acct} at {login_time} followed by {len(switches)} "
            f"user-switch event(s){target_clause}{tgt}."
        )
        narrative = (
            f"At {login_time}, successful SSH authentication was recorded for {acct} "
            f"{src}{tgt}. At {su_time}, user-switch activity ({len(switches)} event(s))"
            f"{target_clause} was recorded{su_note}. The sequence spanned {dur} and "
            f"satisfied the configured rule for successful SSH login followed by "
            f"user-switch activity.{tie_note}"
        )
        return summary, narrative

    # Safe fallback for unknown or incomplete rules.
    event_total = sum(counts.values())
    summary = f"Matched rule '{chain_id}' with {event_total} event(s) {src}{tgt}."
    narrative = (
        f"Between {start} and {end} ({dur}), {event_total} supporting event(s) "
        f"were recorded {src}{tgt}, satisfying rule '{chain_id}'.{tie_note}"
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
        return {
            "summary": summary,
            "narrative": narrative,
            "rationale": resolved.get("rationale", ""),
            "limitations": list(resolved.get("limitations") or []),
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
