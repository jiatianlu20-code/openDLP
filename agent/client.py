"""Endpoint DLP Agent runtime: registration, HMAC policy verification, WS hot-reload & offline sync."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import threading
from pathlib import Path
from typing import Any, Dict, Optional

import httpx
import websockets

from agent.channel_monitors import ChannelMonitorManager, EndpointEnforcer
from agent.config import AgentConfig
from agent.local_store import LocalAgentStore
from dlp_engine.models import PolicyEvalResult
from dlp_engine.policy_evaluator import PolicyEvaluator

logger = logging.getLogger("dlp.agent")


def verify_signed_envelope(envelope: Dict[str, Any], verify_key: str) -> bool:
    """Verify SHA-256 digest and HMAC-SHA256 signature of a PolicyBundle."""
    bundle = envelope.get("bundle")
    expected_sha = envelope.get("sha256", "")
    expected_hmac = envelope.get("hmac_signature", "")
    if not isinstance(bundle, dict) or not expected_sha or not expected_hmac:
        return False
    raw = json.dumps(bundle, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    digest = hashlib.sha256(raw).hexdigest()
    sig = hmac.new(verify_key.encode("utf-8"), raw, hashlib.sha256).hexdigest()
    return hmac.compare_digest(digest, expected_sha) and hmac.compare_digest(sig, expected_hmac)


class EndpointDLPAgent:
    """Production-style lightweight Endpoint DLP Agent."""

    def __init__(self, config: AgentConfig) -> None:
        self.config = config
        self.config.ensure_dirs()
        self.store = LocalAgentStore(self.config.state_dir)

        self.agent_id: str = ""
        self.agent_token: str = ""
        self.verify_key: str = ""
        self.current_policy_version: int = 0

        self._eval_lock = threading.RLock()
        self._evaluator: Optional[PolicyEvaluator] = None
        self._running = False

        self.enforcer = EndpointEnforcer(
            get_evaluator=self.get_evaluator,
            on_incident=self._handle_local_incident,
            quarantine_dir=self.config.quarantine_dir,
            user_account=self.config.user_account,
            max_file_bytes=self.config.max_file_bytes,
            fail_mode=self.config.fail_mode,
        )
        self.monitors = ChannelMonitorManager(
            enforcer=self.enforcer,
            watch_dirs=self.config.watch_dirs,
            usb_dirs=self.config.usb_dirs,
            enable_clipboard=self.config.enable_clipboard,
            clipboard_poll_interval=self.config.clipboard_poll_interval,
        )

        # Load cached credentials & offline policy bundle immediately (offline resilience!)
        self._bootstrap_from_local_cache()

    def _bootstrap_from_local_cache(self) -> None:
        creds = self.store.load_credentials()
        if creds:
            self.agent_id = creds.get("agent_id", "")
            self.agent_token = creds.get("agent_token", "")
            self.verify_key = creds.get("bundle_verify_key", "")
        cached_envelope = self.store.load_policy_bundle()
        if cached_envelope and self.verify_key:
            if verify_signed_envelope(cached_envelope, self.verify_key):
                self._apply_verified_bundle(cached_envelope, persist=False)
                logger.info("Loaded offline cached PolicyBundle v%d", self.current_policy_version)

    def get_evaluator(self) -> Optional[PolicyEvaluator]:
        with self._eval_lock:
            return self._evaluator

    def _auth_headers(self) -> Dict[str, str]:
        return {
            "X-Agent-Id": self.agent_id,
            "X-Agent-Token": self.agent_token,
        }

    def _apply_verified_bundle(self, envelope: Dict[str, Any], persist: bool = True) -> tuple[bool, str]:
        if not verify_signed_envelope(envelope, self.verify_key):
            logger.error("PolicyBundle HMAC signature verification FAILED! Rejecting tampered bundle.")
            return False, "HMAC-SHA256 签名校验失败，拒绝加载"

        bundle = envelope["bundle"]
        new_evaluator = PolicyEvaluator(bundle)
        with self._eval_lock:
            self._evaluator = new_evaluator
            self.current_policy_version = int(bundle.get("version", 0))
        if persist:
            self.store.save_policy_bundle(envelope)
        logger.info(
            "Atomically hot-reloaded PolicyBundle v%d (policies=%d, rules=%d)",
            self.current_policy_version,
            len(new_evaluator.policies),
            len(new_evaluator.rules_map),
        )
        return True, "OK"

    def register(self) -> bool:
        """Register with control plane using Enrollment Token (idempotent if agent_id exists)."""
        url = f"{self.config.server_url.rstrip('/')}/api/v1/agents/register"
        payload = {
            "enrollment_token": self.config.enrollment_token,
            "hostname": self.config.hostname,
            "os_type": self.config.os_type,
            "os_version": self.config.os_version,
            "ip_address": self.config.ip_address,
            "agent_version": self.config.agent_version,
            "user_account": self.config.user_account,
            "agent_id": self.agent_id or None,
        }
        try:
            with httpx.Client(timeout=10.0) as client:
                resp = client.post(url, json=payload)
                resp.raise_for_status()
                data = resp.json()
        except Exception as exc:
            logger.warning("Agent registration failed (will stay in offline mode if cached): %s", exc)
            return False

        self.agent_id = data["agent_id"]
        self.agent_token = data["agent_token"]
        self.verify_key = data["bundle_verify_key"]
        self.store.save_credentials(self.agent_id, self.agent_token, self.verify_key)

        latest = data.get("latest_policy")
        if latest:
            self._apply_verified_bundle(latest, persist=True)
        logger.info("Agent registered successfully: id=%s hostname=%s", self.agent_id, self.config.hostname)
        return True

    def pull_and_apply_policy(self, version: Optional[int] = None) -> tuple[bool, str]:
        url = f"{self.config.server_url.rstrip('/')}/api/v1/agents/policy/bundle"
        params = {"version": version} if version else {}
        try:
            with httpx.Client(timeout=10.0) as client:
                resp = client.get(url, headers=self._auth_headers(), params=params)
                resp.raise_for_status()
                envelope = resp.json()
        except Exception as exc:
            return False, f"拉取策略包失败: {exc}"
        return self._apply_verified_bundle(envelope, persist=True)

    def send_heartbeat(self) -> Optional[Dict[str, Any]]:
        if not self.agent_id:
            return None
        url = f"{self.config.server_url.rstrip('/')}/api/v1/agents/heartbeat"
        payload = {
            "current_policy_version": self.current_policy_version,
            "sync_status": "SYNCED",
            "ip_address": self.config.ip_address,
            "user_account": self.config.user_account,
            "channels_status": self.monitors.channels_status,
            "metrics": {"offline_queue_size": self.store.queue_size()},
        }
        try:
            with httpx.Client(timeout=8.0) as client:
                resp = client.post(url, headers=self._auth_headers(), json=payload)
                resp.raise_for_status()
                data = resp.json()
            if data.get("need_update"):
                ok, err = self.pull_and_apply_policy(data.get("target_policy_version"))
                if ok:
                    self.send_heartbeat()
                else:
                    logger.error("Heartbeat-triggered policy sync failed: %s", err)
            return data
        except Exception as exc:
            logger.debug("Heartbeat skipped (offline): %s", exc)
            return None

    def _handle_local_incident(self, incident: Dict[str, Any]) -> None:
        """Immediately try uploading incident; fall back to durable offline queue on error."""
        if not self.agent_id:
            self.store.enqueue_incident(incident)
            return
        url = f"{self.config.server_url.rstrip('/')}/api/v1/incidents/report"
        try:
            with httpx.Client(timeout=5.0) as client:
                resp = client.post(url, headers=self._auth_headers(), json=incident)
                resp.raise_for_status()
            logger.info("Reported incident %s to control plane.", incident["id"])
        except Exception as exc:
            logger.warning("Control plane unreachable; queued incident %s offline: %s", incident["id"], exc)
            self.store.enqueue_incident(incident)

    def flush_offline_incidents(self) -> int:
        if not self.agent_id:
            return 0
        pending = self.store.peek_incidents(limit=50)
        if not pending:
            return 0
        url = f"{self.config.server_url.rstrip('/')}/api/v1/incidents/report-batch"
        try:
            with httpx.Client(timeout=10.0) as client:
                resp = client.post(url, headers=self._auth_headers(), json=pending)
                resp.raise_for_status()
            self.store.drop_incidents(len(pending))
            logger.info("Flushed %d offline queued incidents to control plane.", len(pending))
            return len(pending)
        except Exception:
            return 0

    def inspect_text(self, text: str, channel: str = "CLIPBOARD") -> PolicyEvalResult:
        return self.enforcer.enforce_text(text, channel=channel)

    def inspect_file(self, path: str | Path, channel: str = "FILE_TRANSFER") -> PolicyEvalResult:
        return self.enforcer.enforce_file(Path(path), channel=channel)

    async def _ws_loop(self) -> None:
        base_ws = self.config.server_url.rstrip("/").replace("https://", "wss://").replace("http://", "ws://")
        while self._running:
            if not self.agent_id:
                await asyncio.sleep(2)
                continue
            ws_url = f"{base_ws}/ws/agent/{self.agent_id}?token={self.agent_token}"
            try:
                async with websockets.connect(ws_url, ping_interval=20, ping_timeout=10) as ws:
                    logger.info("Connected to Control Plane WS push hub: %s", ws_url.split("?")[0])
                    # Acknowledge current loaded policy version immediately on connect
                    if self.current_policy_version > 0:
                        await ws.send(json.dumps({"type": "POLICY_ACK", "version": self.current_policy_version}))
                    self.flush_offline_incidents()

                    async for raw_msg in ws:
                        msg = json.loads(raw_msg)
                        mtype = msg.get("type")
                        if mtype in ("POLICY_UPDATE", "POLICY_CHECK"):
                            target_ver = int(msg.get("version") or msg.get("latest_version") or 0)
                            force = bool(msg.get("force", False))
                            if force or target_ver > self.current_policy_version:
                                ok, err = await asyncio.to_thread(self.pull_and_apply_policy, target_ver or None)
                                if ok:
                                    await ws.send(
                                        json.dumps({"type": "POLICY_ACK", "version": self.current_policy_version})
                                    )
                                else:
                                    await ws.send(json.dumps({"type": "POLICY_NACK", "error": err}))
            except Exception as exc:
                logger.warning("WS connection lost (%s); reconnecting in 3s (offline protection remains active)", exc)
                await asyncio.sleep(3)

    async def _heartbeat_loop(self) -> None:
        while self._running:
            await asyncio.to_thread(self.send_heartbeat)
            await asyncio.to_thread(self.flush_offline_incidents)
            await asyncio.sleep(self.config.heartbeat_interval)

    async def run_forever(self) -> None:
        self._running = True
        if not self.register() and self._evaluator is None:
            logger.warning("Initial registration failed and no cached bundle exists; retrying in background...")
        self.monitors.start()
        try:
            await asyncio.gather(self._ws_loop(), self._heartbeat_loop())
        finally:
            self._running = False
            self.monitors.stop()
