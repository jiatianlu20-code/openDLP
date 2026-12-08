"""CLI Entrypoint for Endpoint DLP Agent.

Example:
    python -m agent.main \
      --server http://127.0.0.1:8000 \
      --token poc-enroll-token-2026 \
      --hostname FIN-DEMO-01 \
      --watch-dir ./data/poc_outbound \
      --usb-dir ./data/poc_usb
"""

from __future__ import annotations

import argparse
import asyncio
import logging
from pathlib import Path

from agent.client import EndpointDLPAgent
from agent.config import AgentConfig


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Endpoint DLP Agent (策略下发与终端实时拦截)")
    parser.add_argument("--server", default="http://127.0.0.1:8000", help="DLP 服务端地址")
    parser.add_argument("--token", default="poc-enroll-token-2026", help="终端安装注册令牌")
    parser.add_argument("--hostname", default="", help="自定义终端主机名（POC 多机模拟用）")
    parser.add_argument("--user", default="", help="自定义登录用户名")
    parser.add_argument("--state-dir", default="./data/agent_state", help="本地状态与离线缓存目录")
    parser.add_argument("--quarantine-dir", default="./data/quarantine", help="违规文件本地隔离区")
    parser.add_argument("--watch-dir", action="append", default=[], help="受控文件外发监控目录（可多次指定）")
    parser.add_argument("--usb-dir", action="append", default=[], help="受控 USB/移动存储目录（可多次指定）")
    parser.add_argument("--no-clipboard", action="store_true", help="禁用系统剪贴板轮询")
    parser.add_argument("--heartbeat", type=int, default=15, help="心跳周期（秒）")
    return parser.parse_args()


def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    args = parse_args()
    cfg = AgentConfig(
        server_url=args.server,
        enrollment_token=args.token,
        state_dir=Path(args.state_dir),
        quarantine_dir=Path(args.quarantine_dir),
        watch_dirs=[Path(p) for p in args.watch_dirs] if hasattr(args, "watch_dirs") else [Path(p) for p in args.watch_dir],
        usb_dirs=[Path(p) for p in args.usb_dir],
        enable_clipboard=not args.no_clipboard,
        heartbeat_interval=args.heartbeat,
    )
    if args.hostname:
        cfg.hostname = args.hostname
    if args.user:
        cfg.user_account = args.user
    if not cfg.watch_dirs and not cfg.usb_dirs:
        cfg.watch_dirs = [Path("./data/poc_outbound")]

    agent = EndpointDLPAgent(cfg)
    try:
        asyncio.run(agent.run_forever())
    except KeyboardInterrupt:
        logging.getLogger("dlp.agent").info("Agent stopped by user.")


if __name__ == "__main__":
    main()
