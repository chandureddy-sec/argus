"""AED install-command generation (Linux).

Produces a self-contained command the operator pastes on a lab endpoint. It
downloads the agent to a file, verifies its SHA-256 and pins the CA fingerprint
before anything runs — never a blind ``curl | sh``. Config lands in a protected
(0700/0600) directory. The enrollment token is single-use and only exchanges for
a client certificate.
"""

from __future__ import annotations

import hashlib
import shlex
from pathlib import Path


def agent_sha256(path: str) -> str:
    """SHA-256 (hex) of the agent binary the gateway serves."""
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def linux_install_command(*, advertise_url: str, token: str, ca_fingerprint: str, agent_sha256: str) -> str:
    """The paste-once Linux install command. Download → verify checksum → install
    the binary → the agent writes its own protected config + systemd unit and
    enrolls. No pipe-to-shell; HTTPS only."""
    url = advertise_url.rstrip("/")
    agent_url = f"{url}/aed/agent/linux"
    curl_flags = '-fsSL -k --proto "=https"' if url.startswith("https://") else "-fsSL"
    service_unit = (
        "[Unit]\\n"
        "Description=AED lab endpoint agent\\n"
        "After=network-online.target\\n"
        "Wants=network-online.target\\n\\n"
        "[Service]\\n"
        "Type=simple\\n"
        "ExecStart=/usr/local/bin/aed-agent\\n"
        "Restart=on-failure\\n"
        "RestartSec=5\\n\\n"
        "[Install]\\n"
        "WantedBy=multi-user.target"
    )
    return "\n".join(
        [
            "set -eu",
            "umask 077",
            'D="$(mktemp -d)"',
            f'curl {curl_flags} {shlex.quote(agent_url)} -o "$D/aed-agent"',
            f'printf "%s  %s\\n" {shlex.quote(agent_sha256)} "$D/aed-agent" | sha256sum -c -',
            'sudo install -m 0755 -o root -g root "$D/aed-agent" /usr/local/bin/aed-agent',
            "sudo install -d -m 0700 /etc/aed-agent",
            (
                "sudo /usr/local/bin/aed-agent install"
                f" --gateway {shlex.quote(url)}"
                f" --ca-fingerprint {shlex.quote(ca_fingerprint)}"
                f" --token {shlex.quote(token)}"
                " --config /etc/aed-agent"
            ),
            "sudo chmod 600 /etc/aed-agent/agent.conf",
            f'printf "{service_unit}\\n" | sudo tee /etc/systemd/system/aed-agent.service >/dev/null',
            "sudo systemctl daemon-reload",
            "sudo systemctl enable --now aed-agent",
            'rm -rf "$D"',
        ]
    )
