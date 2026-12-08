"""Offline-resilient local storage for Agent credentials, PolicyBundle & incident queue."""

from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional


class LocalAgentStore:
    def __init__(self, state_dir: Path) -> None:
        self.state_dir = state_dir
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.creds_path = self.state_dir / "credentials.json"
        self.bundle_path = self.state_dir / "policy_bundle.json"
        self.queue_path = self.state_dir / "offline_incidents.jsonl"
        self._lock = threading.Lock()

    def load_credentials(self) -> Optional[Dict[str, str]]:
        if not self.creds_path.exists():
            return None
        try:
            return json.loads(self.creds_path.read_text(encoding="utf-8"))
        except Exception:
            return None

    def save_credentials(self, agent_id: str, agent_token: str, verify_key: str) -> None:
        with self._lock:
            self.creds_path.write_text(
                json.dumps(
                    {
                        "agent_id": agent_id,
                        "agent_token": agent_token,
                        "bundle_verify_key": verify_key,
                    },
                    ensure_ascii=False,
                    indent=2,
                ),
                encoding="utf-8",
            )

    def load_policy_bundle(self) -> Optional[Dict[str, Any]]:
        if not self.bundle_path.exists():
            return None
        try:
            return json.loads(self.bundle_path.read_text(encoding="utf-8"))
        except Exception:
            return None

    def save_policy_bundle(self, signed_envelope: Dict[str, Any]) -> None:
        with self._lock:
            tmp = self.bundle_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(signed_envelope, ensure_ascii=False), encoding="utf-8")
            tmp.replace(self.bundle_path)

    def enqueue_incident(self, incident: Dict[str, Any]) -> None:
        with self._lock:
            with self.queue_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(incident, ensure_ascii=False) + "\n")

    def peek_incidents(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock:
            if not self.queue_path.exists():
                return []
            items: List[Dict[str, Any]] = []
            for line in self.queue_path.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    items.append(json.loads(line))
                except Exception:
                    continue
                if len(items) >= limit:
                    break
            return items

    def drop_incidents(self, count: int) -> None:
        with self._lock:
            if not self.queue_path.exists():
                return
            lines = [l for l in self.queue_path.read_text(encoding="utf-8").splitlines() if l.strip()]
            remaining = lines[count:]
            if remaining:
                self.queue_path.write_text("\n".join(remaining) + "\n", encoding="utf-8")
            else:
                self.queue_path.unlink(missing_ok=True)

    def queue_size(self) -> int:
        with self._lock:
            if not self.queue_path.exists():
                return 0
            return sum(1 for l in self.queue_path.read_text(encoding="utf-8").splitlines() if l.strip())
