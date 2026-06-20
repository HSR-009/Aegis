class SessionTracker:
    """
    Tracks which source_ip is currently behind each username.
    Used to enrich events that don't contain source_ip.
    """

    def __init__(self):
        self.active_sessions = {}

    def update(self, event):

        if (
            event.event_type == "SSH_SUCCESS_LOGIN"
            and event.source_ip
        ):
            self.active_sessions[event.user] = event.source_ip

    def enrich(self, event):

        if (
            event.event_type in ("SUDO_EXECUTION", "USER_SWITCH")
            and not event.source_ip
        ):

            known_ip = self.active_sessions.get(event.user)

            if known_ip:
                event.source_ip = known_ip

        return event
