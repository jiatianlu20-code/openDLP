# 终端数据防泄密 (DLP) POC 与商业交付操作指南

## 1. 极速启动方式

### 方式 A：Docker Compose 一键 POC 启动（推荐售前交付）

```bash
cd deploy
docker compose up -d --build
```

启动完成后访问 `http://<服务器IP>:8000`：
- **超级管理员**：`admin` / `Admin@123456`
- **合规审计员**：`auditor` / `Audit@123456`

### 方式 B：单机本机脚本一键启动

```bash
chmod +x deploy/start_poc.sh
./deploy/start_poc.sh
```

---

## 2. 现场 POC 实时策略下发与终端拦截演示步骤

1. **查看终端实时纳管**：进入「终端资产与同步」页，可见已接入的终端状态为绿色 **在线 (WS实时)**，策略版本已对齐 `v1`。
2. **演示策略秒级下发**：进入「策略编排与下发」页，修改任意策略或新建自定义规则策略，点击 **「发布并下发终端」**，生成签名策略包 `v2`；切回「终端资产与同步」，3 秒内即可看到终端自动验签热更新至 `v2` 并显示 **已同步**。
3. **演示真实文件外发强拦截**：
   - 将任意包含真实校验位身份证号、银行卡号或阿里云 AK 的 `.txt` / `.csv` / `.docx` / `.xlsx` 文件放入监控目录（Docker 模式为 `deploy/poc_demo_dirs/finance_usb/`，本机模式为 `data/poc_usb/`）。
   - Agent 毫秒级检测到违规内容，立即将文件移入隔离区 `quarantine/` 并在原目录留下 `.DLP_BLOCKED.txt` 拦截通知。
   - 控制台右下角立即弹出 **WebSocket 实时拦截告警**，「拦截事件与取证」页自动展示打码后的脱敏证据片段。
4. **演示智能正则生成**：进入「敏感规则与正则助手」，点击「智能正则生成助手」，输入 3 条客户业务合同号正样本与负样本，自动生成正则、完成 ReDoS 体检并一键转存规则下发至终端。
5. **导出 POC 评估报告**：进入「合规与 POC 报告」，点击 **「生成可打印 HTML / PDF 报告」** 或导出 Excel 兼容 CSV 明细。

---

## 3. 生产交付切换清单（模块化单体平滑升级）

1. **切换 PostgreSQL**：设置环境变量 `DATABASE_URL=postgresql+psycopg://<user>:<pass>@<host>:5432/dlp`。
2. **轮换生产密钥**：务必配置强随机 `DLP_JWT_SECRET` 与 `DLP_BUNDLE_HMAC_SECRET`，并修改默认管理员密码与停用默认 POC 注册令牌 `poc-enroll-token-2026`。
3. **开启 HTTPS/WSS**：前置 Nginx 或企业负载均衡终止 TLS 1.3，终端启动参数使用 `--server https://dlp.example.com`。
