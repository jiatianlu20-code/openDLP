"""In-process WebSocket Hub & Event Bus for instant Policy Push & Live SOC Alerts.

Because we intentionally follow a Modular Monolith architecture, strategy publish
notifications and live incident streams propagate directly inside this hub with
sub-millisecond overhead and zero external message broker dependency.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any, Dict, Iterable, List, Optional, Set

from fastapi import WebSocket

logger = logging.getLogger("dlp.hub")


class RealtimeHub:
    def __init__(self) -> None:
        self._agent_sockets: Dict[str, WebSocket] = {}
        self._console_sockets: Set[WebSocket] = set()
        self._lock = asyncio.Lock()

    async def register_agent(self, agent_id: str, ws: WebSocket) -> None:
        await ws.accept()
        async with self._lock:
            old = self._agent_sockets.get(agent_id)
            self._agent_sockets[agent_id] = ws
        if old is not None and old is not ws:
            try:
                await old.close(code=1000)
            except Exception:
                pass
        logger.info("Agent WS connected: %s (total=%d)", agent_id, len(self._agent_sockets))
        await self.broadcast_console({"type": "AGENT_STATUS", "agent_id": agent_id, "status": "ONLINE"})

    async def unregister_agent(self, agent_id: str, ws: WebSocket) -> None:
        async with self._lock:
            if self._agent_sockets.get(agent_id) is ws:
                self._agent_sockets.pop(agent_id, None)
        logger.info("Agent WS disconnected: %s", agent_id)

    async def register_console(self, ws: WebSocket) -> None:
        await ws.accept()
        async with self._lock:
            self._console_sockets.add(ws)

    async def unregister_console(self, ws: WebSocket) -> None:
        async with self._lock:
            self._console_sockets.discard(ws)

    def connected_agent_ids(self) -> List[str]:
        return list(self._agent_sockets.keys())

    async def push_to_agent(self, agent_id: str, message: Dict[str, Any]) -> bool:
        async with self._lock:
            ws = self._agent_sockets.get(agent_id)
        if ws is None:
            return False
        try:
            await ws.send_json(message)
            return True
        except Exception as exc:
            logger.warning("Push to agent %s failed: %s", agent_id, exc)
            await self.unregister_agent(agent_id, ws)
            return False

    async def push_policy_update(
        self,
        version: int,
        sha256: str,
        target_agent_ids: Optional[Iterable[str]] = None,
    ) -> int:
        payload = {
            "type": "POLICY_UPDATE",
            "version": version,
            "sha256": sha256,
        }
        async with self._lock:
            items = list(self._agent_sockets.items())
        allowed = set(target_agent_ids) if target_agent_ids is not None else None
        pushed = 0
        for aid, ws in items:
            if allowed is not None and aid not in allowed:
                continue
            try:
                await ws.send_json(payload)
                pushed += 1
            except Exception:
                await self.unregister_agent(aid, ws)

        await self.broadcast_console(
            {
                "type": "POLICY_PUBLISHED",
                "version": version,
                "sha256": sha256,
                "pushed_agents": pushed,
            }
        )
        return pushed

    async def broadcast_console(self, message: Dict[str, Any]) -> None:
        async with self._lock:
            sockets = list(self._console_sockets)
        for ws in sockets:
            try:
                await ws.send_json(message)
            except Exception:
                await self.unregister_console(ws)


hub = RealtimeHub()
