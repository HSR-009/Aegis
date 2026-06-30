import subprocess

METASPLOITABLE_HOST = "192.168.56.105"
SSH_KEY = "/home/kali/.ssh/aegis_key"


def stream_logs(host=METASPLOITABLE_HOST):

    cmd = [
        "ssh",
        "-i", SSH_KEY,
        "-o", "HostKeyAlgorithms=+ssh-rsa",
        "-o", "PubkeyAcceptedAlgorithms=+ssh-rsa",
        "-o", "StrictHostKeyChecking=no",
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=5",
        f"msfadmin@{host}",
        "tail -f /var/log/auth.log"
    ]

    process = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True
    )

    for line in process.stdout:
        yield line.strip()
