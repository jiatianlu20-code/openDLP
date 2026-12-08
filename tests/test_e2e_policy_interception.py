"""End-to-end integration test:
Modular Monolith Server + Signed Policy Bundle + Endpoint Agent Real Interception + Reports.
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

from fastapi.testclient import TestClient

# Point DB to an isolated temp SQLite file before importing backend.main
_TMP_DIR = Path(tempfile.mkdtemp(prefix="dlp_e2e_"))
os.environ["DATABASE_URL"] = f"sqlite:///{(_TMP_DIR / 'test_dlp.db').as_posix()}"

from agent.client import verify_signed_envelope
from agent.channel_monitors import EndpointEnforcer
from agent.local_store import LocalAgentStore
from backend.main import app
from dlp_engine.policy_evaluator import PolicyEvaluator


def _make_valid_id_card(body17: str = "44030119920518234") -> str:
    weights = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2]
    check_map = "10X98765432"
    checksum = sum(int(body17[i]) * weights[i] for i in range(17)) % 11
    return body17 + check_map[checksum]


def test_full_policy_distribution_and_endpoint_interception_flow():
    with TestClient(app) as client:
        # 1. Health check
        h = client.get("/api/v1/health")
        assert h.status_code == 200
        assert h.json()["architecture"] == "modular-monolith"

        # 2. Admin login
        login = client.post("/api/v1/auth/login", json={"username": "admin", "password": "Admin@123456"})
        assert login.status_code == 200
        token = login.json()["access_token"]
        admin_headers = {"Authorization": f"Bearer {token}"}

        # 3. Verify seeded 26 built-in rules & compliance policies
        rules_resp = client.get("/api/v1/rules", headers=admin_headers)
        assert rules_resp.status_code == 200
        assert len(rules_resp.json()) >= 25

        # 4. Register an Endpoint Agent using the seeded POC Enrollment Token
        reg = client.post(
            "/api/v1/agents/register",
            json={
                "enrollment_token": "poc-enroll-token-2026",
                "hostname": "POC-ENDPOINT-01",
                "os_type": "Linux",
                "ip_address": "192.168.10.88",
                "user_account": "alice",
            },
        )
        assert reg.status_code == 200
        reg_data = reg.json()
        agent_id = reg_data["agent_id"]
        agent_token = reg_data["agent_token"]
        verify_key = reg_data["bundle_verify_key"]
        agent_headers = {"X-Agent-Id": agent_id, "X-Agent-Token": agent_token}

        # Verify HMAC-SHA256 signature on initial PolicyBundle v1
        envelope_v1 = reg_data["latest_policy"]
        assert envelope_v1["version"] == 1
        assert verify_signed_envelope(envelope_v1, verify_key) is True

        # Ensure tampered bundle is rejected
        tampered = dict(envelope_v1)
        tampered["bundle"] = dict(envelope_v1["bundle"], version=999)
        assert verify_signed_envelope(tampered, verify_key) is False

        # 5. Admin creates a new custom rule & policy and publishes PolicyBundle v2
        custom_rule = client.post(
            "/api/v1/rules",
            headers=admin_headers,
            json={
                "code": "CONTRACT_CODE",
                "name": "内部核心合同编号",
                "category": "SECRET",
                "level": "L4",
                "patterns": [r"HT-2026-\d{4}"],
                "base_confidence": 0.95,
            },
        )
        assert custom_rule.status_code == 200

        new_policy = client.post(
            "/api/v1/policies",
            headers=admin_headers,
            json={
                "name": "拦截核心合同编号外发至U盘/目录",
                "compliance_template": "SECRET",
                "priority": 1,
                "enabled": True,
                "scope_type": "ALL",
                "channels": ["FILE_TRANSFER", "USB_STORAGE", "CLIPBOARD"],
                "condition_logic": "OR",
                "conditions": [{"entity_code": "CONTRACT_CODE", "min_count": 1, "min_confidence": 0.8}],
                "action": "QUARANTINE",
            },
        )
        assert new_policy.status_code == 200

        pub = client.post(
            "/api/v1/policies/publish",
            headers=admin_headers,
            json={"changelog": "新增核心合同编号防外泄拦截策略"},
        )
        assert pub.status_code == 200
        assert pub.json()["release"]["version"] == 2

        # 6. Agent pulls signed v2 bundle, verifies HMAC, hot-reloads locally, and sends heartbeat ACK
        pull = client.get("/api/v1/agents/policy/bundle", headers=agent_headers)
        assert pull.status_code == 200
        envelope_v2 = pull.json()
        assert envelope_v2["version"] == 2
        assert verify_signed_envelope(envelope_v2, verify_key) is True

        store = LocalAgentStore(_TMP_DIR / "agent_state")
        store.save_policy_bundle(envelope_v2)
        evaluator_v2 = PolicyEvaluator(envelope_v2["bundle"])

        hb = client.post(
            "/api/v1/agents/heartbeat",
            headers=agent_headers,
            json={"current_policy_version": 2, "sync_status": "SYNCED"},
        )
        assert hb.status_code == 200
        assert hb.json()["need_update"] is False

        # Verify Console sees Agent as SYNCED at v2
        agents_list = client.get("/api/v1/agents", headers=admin_headers).json()
        my_agent = next(a for a in agents_list["items"] if a["id"] == agent_id)
        assert my_agent["sync_status"] == "SYNCED"
        assert my_agent["current_policy_version"] == 2

        # 7. Real Endpoint File Interception & Quarantine + Incident Reporting
        outbound_dir = _TMP_DIR / "usb_outbound"
        quarantine_dir = _TMP_DIR / "quarantine"
        outbound_dir.mkdir(parents=True, exist_ok=True)

        reported_ids = []

        def _upload_inc(inc_payload):
            r = client.post("/api/v1/incidents/report", headers=agent_headers, json=inc_payload)
            assert r.status_code == 200
            reported_ids.append(r.json()["incident_id"])

        enforcer = EndpointEnforcer(
            get_evaluator=lambda: evaluator_v2,
            on_incident=_upload_inc,
            quarantine_dir=quarantine_dir,
            user_account="alice",
        )

        secret_file = outbound_dir / "客户合同清单.txt"
        secret_file.write_text(f"合同编号 HT-2026-8899，客户身份证 {_make_valid_id_card()}", encoding="utf-8")

        eval_res = enforcer.enforce_file(secret_file, channel="USB_STORAGE")
        assert eval_res.matched is True
        assert eval_res.action == "QUARANTINE"
        # Original file must be physically moved out of USB outbound directory!
        assert not secret_file.exists()
        assert (outbound_dir / "客户合同清单.txt.DLP_BLOCKED.txt").exists()
        assert len(list(quarantine_dir.glob("*客户合同清单.txt"))) == 1
        assert len(reported_ids) == 1

        # 8. Verify Console Incident Audit, Handle Workflow, Dashboard KPIs & HTML/CSV Report Export
        incs = client.get("/api/v1/incidents", headers=admin_headers).json()
        found = next(i for i in incs["items"] if i["id"] == reported_ids[0])
        assert found["action_taken"] == "QUARANTINE"
        assert found["agent_hostname"] == "POC-ENDPOINT-01"
        assert "HT-2026-8899" not in found["masked_evidence"]  # Evidence must be masked!

        handle = client.put(
            f"/api/v1/incidents/{reported_ids[0]}/handle",
            headers=admin_headers,
            json={"status": "CONFIRMED", "handler_note": "POC验收确认有效拦截"},
        )
        assert handle.status_code == 200
        assert handle.json()["incident"]["status"] == "CONFIRMED"

        dash = client.get("/api/v1/dashboard/overview", headers=admin_headers).json()
        assert dash["kpis"]["synced_agents"] >= 1

        html_rep = client.get("/api/v1/reports/html", headers=admin_headers)
        assert html_rep.status_code == 200
        assert "终端数据防泄密 (DLP) 合规与 POC 评估报告" in html_rep.text

        csv_rep = client.get("/api/v1/reports/csv", headers=admin_headers)
        assert csv_rep.status_code == 200
        assert "POC-ENDPOINT-01" in csv_rep.text

        # 9. Verify Rollback to v1 works cleanly
        rb = client.post("/api/v1/policies/releases/1/rollback", headers=admin_headers)
        assert rb.status_code == 200
        assert rb.json()["release"]["version"] == 3
