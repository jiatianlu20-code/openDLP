from __future__ import annotations

import getpass
import os
import platform
import socket
from dataclasses import dataclass, field
from pathlib import Path
from typing import List


def _detect_local_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


@dataclass
class AgentConfig:
    server_url: str = os.getenv("DLP_SERVER_URL", "http://127.0.0.1:8000")
    enrollment_token: str = os.getenv("DLP_ENROLL_TOKEN", "poc-enroll-token-2026")
    hostname: str = os.getenv("DLP_AGENT_HOSTNAME", socket.gethostname())
    os_type: str = platform.system()
    os_version: str = platform.release()
    ip_address: str = field(default_factory=_detect_local_ip)
    user_account: str = field(default_factory=lambda: os.getenv("DLP_AGENT_USER", getpass.getuser()))
    agent_version: str = "1.0.0-mvp"
    state_dir: Path = field(default_factory=lambda: Path(os.getenv("DLP_AGENT_STATE_DIR", "./data/agent_state")))
    watch_dirs: List[Path] = field(default_factory=list)
    usb_dirs: List[Path] = field(default_factory=list)
    quarantine_dir: Path = field(default_factory=lambda: Path(os.getenv("DLP_QUARANTINE_DIR", "./data/quarantine")))
    enable_clipboard: bool = True
    heartbeat_interval: int = 15
    clipboard_poll_interval: float = 1.5
    max_file_bytes: int = 50 * 1024 * 1024
    fail_mode: str = "OPEN"  # OPEN | CLOSED

    def ensure_dirs(self) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.quarantine_dir.mkdir(parents=True, exist_ok=True)
        for d in self.watch_dirs + self.usb_dirs:
            d.mkdir(parents=True, exist_ok=True)
