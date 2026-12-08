"""Real endpoint channel monitors & enforcement executors (File/USB Directory + Clipboard)."""

from __future__ import annotations

import logging
import platform
import shutil
import subprocess
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from dlp_engine.extractor import extract_text_from_file
from dlp_engine.models import PolicyEvalResult
from dlp_engine.policy_evaluator import PolicyEvaluator

logger = logging.getLogger("dlp.agent.monitors")


def _try_get_clipboard() -> Optional[str]:
    system = platform.system()
    try:
        if system == "Darwin":
            res = subprocess.run(["pbpaste"], capture_output=True, text=True, timeout=1.5)
            return res.stdout if res.returncode == 0 else None
        if system == "Windows":
            res = subprocess.run(
                ["powershell", "-NoProfile", "-Command", "Get-Clipboard"],
                capture_output=True,
                text=True,
                timeout=1.5,
            )
            return res.stdout if res.returncode == 0 else None
        # Linux: try xclip then xsel
        for cmd in (["xclip", "-o", "-selection", "clipboard"], ["xsel", "-ob"]):
            if shutil.which(cmd[0]):
                res = subprocess.run(cmd, capture_output=True, text=True, timeout=1.5)
                if res.returncode == 0:
                    return res.stdout
    except Exception:
        return None
    return None


def _try_set_clipboard(text: str) -> bool:
    system = platform.system()
    try:
        if system == "Darwin":
            subprocess.run(["pbcopy"], input=text, text=True, timeout=1.5, check=True)
            return True
        if system == "Windows":
            subprocess.run(
                ["powershell", "-NoProfile", "-Command", "Set-Clipboard -Value $input"],
                input=text,
                text=True,
                timeout=1.5,
                check=True,
            )
            return True
        for cmd in (["xclip", "-i", "-selection", "clipboard"], ["xsel", "-ib"]):
            if shutil.which(cmd[0]):
                subprocess.run(cmd, input=text, text=True, timeout=1.5, check=True)
                return True
    except Exception:
        return False
    return False


class EndpointEnforcer:
    """Executes local detection and enforcement using the active PolicyEvaluator."""

    def __init__(
        self,
        get_evaluator: Callable[[], Optional[PolicyEvaluator]],
        on_incident: Callable[[Dict[str, Any]], None],
        quarantine_dir: Path,
        user_account: str = "unknown",
        max_file_bytes: int = 50 * 1024 * 1024,
        fail_mode: str = "OPEN",
    ) -> None:
        self.get_evaluator = get_evaluator
        self.on_incident = on_incident
        self.quarantine_dir = quarantine_dir
        self.quarantine_dir.mkdir(parents=True, exist_ok=True)
        self.user_account = user_account
        self.max_file_bytes = max_file_bytes
        self.fail_mode = fail_mode.upper()

    def _emit_incident(
        self,
        eval_res: PolicyEvalResult,
        *,
        channel: str,
        target_summary: str,
        process_name: str = "",
    ) -> Dict[str, Any]:
        payload = {
            "id": f"inc-agt-{uuid.uuid4().hex[:12]}",
            "policy_id": eval_res.policy_id,
            "policy_name": eval_res.policy_name or "",
            "policy_version": eval_res.policy_version,
            "compliance_template": eval_res.compliance_template or "CUSTOM",
            "channel": channel,
            "user_account": self.user_account,
            "process_name": process_name,
            "target_summary": target_summary,
            "action_taken": eval_res.action,
            "severity": eval_res.severity,
            "matched_entities": eval_res.matched_rules,
            "masked_evidence": eval_res.masked_evidence,
            "reason": eval_res.reason,
            "occurred_at": datetime.now(timezone.utc).isoformat(),
        }
        self.on_incident(payload)
        return payload

    def enforce_text(
        self,
        text: str,
        channel: str = "CLIPBOARD",
        process_name: str = "clipboard",
        target_summary: str = "剪贴板文本",
    ) -> PolicyEvalResult:
        evaluator = self.get_evaluator()
        if evaluator is None:
            return PolicyEvalResult(matched=False, action="ALLOW", severity="LOW", reason="本地尚未加载策略包")

        res = evaluator.evaluate(text, channel=channel, process_name=process_name)
        if res.matched:
            logger.warning(
                "[INTERCEPT][%s] action=%s policy=%s reason=%s",
                channel,
                res.action,
                res.policy_name,
                res.reason,
            )
            self._emit_incident(
                res,
                channel=channel,
                target_summary=target_summary,
                process_name=process_name,
            )
        return res

    def enforce_file(
        self,
        file_path: Path,
        channel: str = "FILE_TRANSFER",
        process_name: str = "filesystem",
    ) -> PolicyEvalResult:
        if not file_path.exists() or not file_path.is_file():
            return PolicyEvalResult(matched=False, action="ALLOW", severity="LOW", reason="文件不存在")
        if file_path.name.endswith(".DLP_BLOCKED.txt") or file_path.name.startswith("."):
            return PolicyEvalResult(matched=False, action="ALLOW", severity="LOW", reason="忽略系统/拦截说明文件")

        evaluator = self.get_evaluator()
        if evaluator is None:
            return PolicyEvalResult(matched=False, action="ALLOW", severity="LOW", reason="本地尚未加载策略包")

        try:
            text, fmt = extract_text_from_file(file_path, max_bytes=self.max_file_bytes)
        except ValueError as exc:
            logger.warning("File fuse triggered for %s: %s (fail_mode=%s)", file_path, exc, self.fail_mode)
            if self.fail_mode == "CLOSED":
                quarantined = self._quarantine_file(file_path, f"文件超限熔断阻断: {exc}")
                res = PolicyEvalResult(
                    matched=True,
                    action="BLOCK",
                    severity="HIGH",
                    policy_name="性能熔断保护 (Fail-Closed)",
                    policy_version=evaluator.version,
                    reason=str(exc),
                    masked_evidence=f"已隔离至: {quarantined.name}",
                )
                self._emit_incident(res, channel=channel, target_summary=file_path.name, process_name=process_name)
                return res
            return PolicyEvalResult(matched=False, action="ALLOW", severity="LOW", reason=f"熔断放行: {exc}")

        res = evaluator.evaluate(text, channel=channel, process_name=process_name, file_path=str(file_path))
        if not res.matched:
            return res

        action = res.action.upper()
        if action in ("BLOCK", "QUARANTINE"):
            q_path = self._quarantine_file(file_path, res.reason)
            logger.warning(
                "[FILE INTERCEPTED] %s -> quarantined at %s (%s)",
                file_path,
                q_path,
                res.policy_name,
            )
        elif action == "MASK" and res.masked_content is not None and fmt in ("txt", "csv", "json", "md", "log", "text"):
            try:
                file_path.write_text(res.masked_content, encoding="utf-8")
                logger.warning("[FILE MASKED] %s auto-masked in place", file_path)
            except Exception as exc:
                logger.error("Failed to auto-mask file %s: %s", file_path, exc)

        self._emit_incident(
            res,
            channel=channel,
            target_summary=f"{file_path.name} ({fmt})",
            process_name=process_name,
        )
        return res

    def _quarantine_file(self, src: Path, reason: str) -> Path:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        dest = self.quarantine_dir / f"{stamp}_{uuid.uuid4().hex[:6]}_{src.name}"
        notice_path = src.with_name(f"{src.name}.DLP_BLOCKED.txt")
        try:
            shutil.move(str(src), str(dest))
            notice_path.write_text(
                f"【终端数据防泄密拦截通知】\n"
                f"原文件：{src.name}\n"
                f"拦截原因：{reason}\n"
                f"处理动作：文件已阻止外发并移入本地安全隔离区。\n"
                f"如需业务放行，请联系企业信息安全管理员。\n",
                encoding="utf-8",
            )
        except Exception as exc:
            logger.error("Quarantine move failed for %s: %s", src, exc)
        return dest


class _OutboundDirHandler(FileSystemEventHandler):
    def __init__(self, enforcer: EndpointEnforcer, channel: str) -> None:
        self.enforcer = enforcer
        self.channel = channel
        self._recent: Dict[str, float] = {}

    def _handle(self, path_str: str) -> None:
        now = time.monotonic()
        if now - self._recent.get(path_str, 0.0) < 1.0:
            return
        self._recent[path_str] = now
        # Brief delay so writer flushes bytes
        time.sleep(0.15)
        self.enforcer.enforce_file(Path(path_str), channel=self.channel)

    def on_created(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._handle(str(event.src_path))

    def on_moved(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._handle(str(event.dest_path))

    def on_modified(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._handle(str(event.src_path))


class ChannelMonitorManager:
    """Manages filesystem watchdog observers and optional clipboard polling."""

    def __init__(
        self,
        enforcer: EndpointEnforcer,
        watch_dirs: List[Path],
        usb_dirs: List[Path],
        enable_clipboard: bool = True,
        clipboard_poll_interval: float = 1.5,
    ) -> None:
        self.enforcer = enforcer
        self.watch_dirs = watch_dirs
        self.usb_dirs = usb_dirs
        self.enable_clipboard = enable_clipboard
        self.clipboard_poll_interval = clipboard_poll_interval
        self._observer: Optional[Observer] = None
        self._stop_event = threading.Event()
        self._clip_thread: Optional[threading.Thread] = None
        self.channels_status: Dict[str, str] = {}

    def start(self) -> None:
        self._stop_event.clear()
        if self.watch_dirs or self.usb_dirs:
            self._observer = Observer()
            for d in self.watch_dirs:
                d.mkdir(parents=True, exist_ok=True)
                self._observer.schedule(_OutboundDirHandler(self.enforcer, "FILE_TRANSFER"), str(d), recursive=True)
                self.channels_status[f"FILE_TRANSFER:{d.name}"] = "ACTIVE"
            for d in self.usb_dirs:
                d.mkdir(parents=True, exist_ok=True)
                self._observer.schedule(_OutboundDirHandler(self.enforcer, "USB_STORAGE"), str(d), recursive=True)
                self.channels_status[f"USB_STORAGE:{d.name}"] = "ACTIVE"
            self._observer.start()
            logger.info("Filesystem monitors started: watch=%s usb=%s", self.watch_dirs, self.usb_dirs)

        if self.enable_clipboard:
            probe = _try_get_clipboard()
            if probe is not None:
                self.channels_status["CLIPBOARD"] = "ACTIVE"
                self._clip_thread = threading.Thread(target=self._clipboard_loop, daemon=True)
                self._clip_thread.start()
                logger.info("Real system clipboard monitor started.")
            else:
                self.channels_status["CLIPBOARD"] = "HEADLESS_STANDBY"
                logger.info("No GUI clipboard daemon detected; clipboard channel running in standby/API mode.")

    def _clipboard_loop(self) -> None:
        last_seen = _try_get_clipboard() or ""
        while not self._stop_event.is_set():
            time.sleep(self.clipboard_poll_interval)
            cur = _try_get_clipboard()
            if not cur or cur == last_seen:
                continue
            last_seen = cur
            res = self.enforcer.enforce_text(
                cur,
                channel="CLIPBOARD",
                process_name="system-clipboard",
                target_summary=f"系统剪贴板 ({len(cur)} 字符)",
            )
            if res.matched:
                if res.action in ("BLOCK", "QUARANTINE"):
                    notice = f"[DLP已阻断] 命中策略「{res.policy_name}」，剪贴板内容已清空"
                    if _try_set_clipboard(notice):
                        last_seen = notice
                elif res.action == "MASK" and res.masked_content:
                    if _try_set_clipboard(res.masked_content):
                        last_seen = res.masked_content

    def stop(self) -> None:
        self._stop_event.set()
        if self._observer is not None:
            self._observer.stop()
            self._observer.join(timeout=3)
            self._observer = None
