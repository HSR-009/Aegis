"""Defines configurable detection rules used by the reconstruction engine.

Stage operators:
- Ordered single-type stage: {"event_type": str, "min_count": int}
- Unordered all-of group:    {"all_of": [{"event_type": str, "min_count": int}, ...]}
- Unordered any-of group:    {"any_of": [{"event_type": str, "min_count": int}, ...]}
"""

ATTACK_CHAINS = [
    {
        "id": "brute_force_privesc",
        "name": "SSH Failures, Login and Sudo Activity",
        "severity": "CRITICAL",
        "link_by": "source_ip",
        "match_target_host": True,
        "require_account_continuity_from_step": 0,
        "require_valid_session_from_step": 1,
        "time_window_seconds": 300,
        "steps": [
            {"event_type": "SSH_FAILED_LOGIN", "min_count": 5},
            {"event_type": "SSH_SUCCESS_LOGIN", "min_count": 1},
            {"event_type": "SUDO_EXECUTION", "min_count": 1},
        ],
    },
    {
        "id": "recon_to_bruteforce",
        "name": "Reconnaissance and SSH Login Failures",
        "severity": "HIGH",
        "link_by": "source_ip",
        "match_target_host": True,
        "time_window_seconds": 600,
        "steps": [
            {
                "any_of": [
                    {"event_type": "PORT_SCAN", "min_count": 1},
                    {"event_type": "SERVICE_PROBE", "min_count": 1},
                ]
            },
            {"event_type": "SSH_FAILED_LOGIN", "min_count": 3},
        ],
    },
    {
        "id": "recon_to_access",
        "name": "Reconnaissance Followed by SSH Access",
        "severity": "HIGH",
        "link_by": "source_ip",
        "match_target_host": True,
        "time_window_seconds": 600,
        "steps": [
            {
                "any_of": [
                    {"event_type": "PORT_SCAN", "min_count": 1},
                    {"event_type": "SERVICE_PROBE", "min_count": 1},
                ]
            },
            {"event_type": "SSH_SUCCESS_LOGIN", "min_count": 1},
        ],
    },
    {
        "id": "privesc_via_user_switch",
        "name": "SSH Login and User Switching",
        "severity": "MEDIUM",
        "link_by": "user",
        "match_target_host": True,
        "require_source_ip_consistency": True,
        "require_valid_session_from_step": 0,
        "time_window_seconds": 300,
        "steps": [
            {"event_type": "SSH_SUCCESS_LOGIN", "min_count": 1},
            {"event_type": "USER_SWITCH", "min_count": 1},
        ],
    },
    {
        "id": "recon_only",
        "name": "Reconnaissance Activity",
        "severity": "MEDIUM",
        "link_by": "source_ip",
        "match_target_host": True,
        "time_window_seconds": 600,
        "steps": [
            {
                "any_of": [
                    {"event_type": "PORT_SCAN", "min_count": 1},
                    {"event_type": "SERVICE_PROBE", "min_count": 1},
                ]
            },
        ],
    },
]
