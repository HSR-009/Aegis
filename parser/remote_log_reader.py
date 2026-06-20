import subprocess


def stream_logs(host):

    cmd = [
        "ssh",
        "-o", "HostKeyAlgorithms=+ssh-rsa",
        "-o", "PubkeyAcceptedAlgorithms=+ssh-rsa",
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
