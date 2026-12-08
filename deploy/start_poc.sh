#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

PYTHON="${ROOT_DIR}/.venv/bin/python"
if [ ! -x "$PYTHON" ]; then
  PYTHON="python3"
fi

echo "[1/3] 启动 DLP 模块化单体服务端 (http://0.0.0.0:8000)..."
"$PYTHON" -m uvicorn backend.main:app --host 0.0.0.0 --port 8000 &
SERVER_PID=$!

cleanup() {
  echo "正在停止 POC 服务与终端 Agent..."
  kill "$SERVER_PID" "${AGENT_PID:-}" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

echo "[2/3] 等待服务端就绪..."
for _ in $(seq 1 30); do
  if curl -sf http://127.0.0.1:8000/api/v1/health >/dev/null; then
    break
  fi
  sleep 0.5
done

echo "[3/3] 启动本地真实终端拦截 Agent (监控目录: ./data/poc_outbound 与 ./data/poc_usb)..."
mkdir -p ./data/poc_outbound ./data/poc_usb ./data/quarantine
"$PYTHON" -m agent.main \
  --server http://127.0.0.1:8000 \
  --token poc-enroll-token-2026 \
  --hostname "POC-DEMO-HOST-01" \
  --watch-dir ./data/poc_outbound \
  --usb-dir ./data/poc_usb \
  --quarantine-dir ./data/quarantine &
AGENT_PID=$!

echo "============================================================"
echo "  DLP POC 环境已全部就绪！"
echo "  控制台地址: http://127.0.0.1:8000 (默认账号: admin / Admin@123456)"
echo "  实时拦截测试: 将含身份证/银行卡/密钥的文件拖入 ./data/poc_usb"
echo "  按 Ctrl+C 停止全部服务"
echo "============================================================"

wait
