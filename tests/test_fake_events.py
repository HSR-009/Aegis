from datetime import datetime, timedelta
from engine.reconstruction_engine import match_chain, build_incident
from engine.chain_rules import ATTACK_CHAINS


def make_event(event_type, source_ip, user, ts):
    return {
        "timestamp": ts,
        "event_type": event_type,
        "source_ip": source_ip,
        "dest_ip": None,
        "user": user,
        "host": "metasploitable",
        "raw": "",
        "severity": "LOW"
    }


def test_brute_force_chain():

    base = datetime.now()

    events = []

    for i in range(5):
        events.append(
            make_event(
                "SSH_FAILED_LOGIN",
                "10.0.0.5",
                "root",
                base + timedelta(seconds=i)
            )
        )

    events.append(
        make_event(
            "SSH_SUCCESS_LOGIN",
            "10.0.0.5",
            "root",
            base + timedelta(seconds=10)
        )
    )

    events.append(
        make_event(
            "SUDO_EXECUTION",
            "10.0.0.5",
            "root",
            base + timedelta(seconds=15)
        )
    )

    chain = next(
        c for c in ATTACK_CHAINS
        if c["id"] == "brute_force_privesc"
    )

    result = match_chain(events, chain)

    assert result is not None
    assert len(result) == 7

    incident = build_incident(chain, result)

    assert incident["severity"] == "CRITICAL"
    assert incident["source_ip"] == "10.0.0.5"
    assert len(incident["events"]) == 7

    print("PASS")


if __name__ == "__main__":
    test_brute_force_chain()
