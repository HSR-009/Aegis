"""Defines configurable attack chain rules used by the reconstruction engine."""

ATTACK_CHAINS = [

    {
        "id": "brute_force_privesc",
        "name": "Brute Force Login Followed by Privilege Escalation",
        "severity": "CRITICAL",
        "link_by": "source_ip",
        "time_window_seconds": 300,
        "steps": [
            {"event_type": "SSH_FAILED_LOGIN", "min_count": 5},
            {"event_type": "SSH_SUCCESS_LOGIN", "min_count": 1},
            {"event_type": "SUDO_EXECUTION", "min_count": 1},
        ],
    },

    {
        "id": "recon_to_bruteforce",
        "name": "Reconnaissance Followed by Brute Force Attempt",
        "severity": "HIGH",
        "link_by": "source_ip",
        "time_window_seconds": 600,
        "steps": [
            {
                "any_order": [
                    {
                        "event_type": "PORT_SCAN",
                        "min_count": 1
                    },
                    {
                        "event_type": "SERVICE_PROBE",
                        "min_count": 1
                    }
                ]
            },
            {
                "event_type": "SSH_FAILED_LOGIN",
                "min_count": 3
            },
        ],
    },

    {
        "id": "recon_to_access",
        "name": "Reconnaissance Followed by Successful Access",
        "severity": "HIGH",
        "link_by": "source_ip",
        "time_window_seconds": 600,
        "steps": [
            {
                "any_order": [
                    {
                        "event_type": "PORT_SCAN",
                        "min_count": 1
                    },
                    {
                        "event_type": "SERVICE_PROBE",
                        "min_count": 1
                    }
                ]
            },
            {
                "event_type": "SSH_SUCCESS_LOGIN",
                "min_count": 1
            },
        ],
    },

    {
        "id": "privesc_via_user_switch",
        "name": "Privilege Escalation via User Switch",
        "severity": "MEDIUM",
        "link_by": "user",
        "time_window_seconds": 300,
        "steps": [
            {
                "event_type": "SSH_SUCCESS_LOGIN",
                "min_count": 1
            },
            {
                "event_type": "USER_SWITCH",
                "min_count": 1
            },
        ],
    },

    {
        "id": "recon_only",
        "name": "Reconnaissance Activity Detected",
        "severity": "MEDIUM",
        "link_by": "source_ip",
        "time_window_seconds": 600,
        "steps": [
            {
                "event_type": "PORT_SCAN",
                "min_count": 1
            },
        ],
    }

]
