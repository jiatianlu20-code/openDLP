"""Idempotent bootstrap seed data for instant POC & domestic compliance readiness."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from backend.models import (
    AgentGroup,
    EnrollmentToken,
    Incident,
    Policy,
    PolicyRelease,
    SensitiveType,
    User,
)
from backend.security import hash_password
from backend.services.policy_compiler import compile_and_publish_release
from dlp_engine.builtin_rules import get_builtin_rules

COMPLIANCE_TEMPLATE_PRESETS = [
    {
        "key": "PIPL",
        "name": "《个人信息保护法 (PIPL)》终端防外泄标准包",
        "description": "重点拦截客户身份证号、护照、医疗健康、生物识别及批量手机号通过剪贴板、外发目录与 U 盘外泄。",
        "policies": [
            {
                "name": "【个保法】禁止剪贴板/外发目录泄露公民身份证与医疗敏感信息",
                "description": "依据《个人信息保护法》第二十八条，命中身份证号或医疗健康/生物识别信息立即强阻断并留证。",
                "compliance_template": "PIPL",
                "priority": 10,
                "enabled": True,
                "scope_type": "ALL",
                "scope_targets": [],
                "channels": ["CLIPBOARD", "FILE_TRANSFER", "USB_STORAGE", "WEB_UPLOAD", "IM_CHAT"],
                "condition_logic": "OR",
                "conditions": [
                    {"entity_code": "ID_CARD", "min_count": 1, "min_confidence": 0.8},
                    {"entity_code": "MEDICAL_INFO", "min_count": 1, "min_confidence": 0.75},
                    {"entity_code": "BIOMETRIC_KEYWORD", "min_count": 1, "min_confidence": 0.75},
                ],
                "action": "BLOCK",
                "exceptions": {"trusted_processes": [], "trusted_paths": [], "ignore_keywords": ["【公开脱敏样例】"]},
            },
            {
                "name": "【个保法】批量客户手机号/邮箱剪贴板外发自动脱敏",
                "description": "单次复制含 2 条及以上手机号或 3 条及以上邮箱地址时，终端自动执行脱敏替换，兼顾办公效率与合规。",
                "compliance_template": "PIPL",
                "priority": 25,
                "enabled": True,
                "scope_type": "ALL",
                "scope_targets": [],
                "channels": ["CLIPBOARD", "IM_CHAT"],
                "condition_logic": "OR",
                "conditions": [
                    {"entity_code": "MOBILE_PHONE", "min_count": 2, "min_confidence": 0.8},
                    {"entity_code": "EMAIL", "min_count": 3, "min_confidence": 0.8},
                ],
                "action": "MASK",
                "exceptions": {},
            },
        ],
    },
    {
        "key": "FINANCE",
        "name": "金融行业 JR/T 0197 数据分级防护包",
        "description": "保护 3-4 级金融敏感数据（银行卡号、CVV 安全码、未公开财务报表、薪酬明细与证券账号）防止拷贝至 U 盘或外发。",
        "policies": [
            {
                "name": "【JR/T 0197】金融银行卡/CVV与内部财务机密外发强隔离",
                "description": "文件外发或拷入 U 盘包含银行卡号、安全码或未审计财务/薪资机密时，立即隔离并上报告警。",
                "compliance_template": "FINANCE",
                "priority": 12,
                "enabled": True,
                "scope_type": "ALL",
                "scope_targets": [],
                "channels": ["FILE_TRANSFER", "USB_STORAGE", "WEB_UPLOAD", "CLIPBOARD"],
                "condition_logic": "OR",
                "conditions": [
                    {"entity_code": "BANK_CARD", "min_count": 1, "min_confidence": 0.85},
                    {"entity_code": "BANK_CVV", "min_count": 1, "min_confidence": 0.8},
                    {"entity_code": "FINANCIAL_REPORT_SECRET", "min_count": 1, "min_confidence": 0.75},
                ],
                "action": "QUARANTINE",
                "exceptions": {},
            }
        ],
    },
    {
        "key": "SECRET",
        "name": "《数据安全法》/ 等保 2.0 政企标密防护包",
        "description": "识别绝密/机密/核心商密与内部公文发文字号，防止核心数据与重要数据违规外传。",
        "policies": [
            {
                "name": "【数安法/等保2.0】绝密/机密/核心商密文档严禁外发",
                "description": "文档或文本携带绝密、机密、核心商密等高密级标识时，全通道强制阻断。",
                "compliance_template": "SECRET",
                "priority": 5,
                "enabled": True,
                "scope_type": "ALL",
                "scope_targets": [],
                "channels": ["CLIPBOARD", "FILE_TRANSFER", "USB_STORAGE", "WEB_UPLOAD", "IM_CHAT"],
                "condition_logic": "OR",
                "conditions": [
                    {"entity_code": "CLASSIFICATION_TOP_SECRET", "min_count": 1, "min_confidence": 0.8},
                ],
                "action": "BLOCK",
                "exceptions": {},
            },
            {
                "name": "【等保2.0】内部受控资料与红头公文外发警示审计",
                "description": "检测到“内部资料/仅限内部传阅”或红头公文字号外发时，弹出合规警示并留痕。",
                "compliance_template": "SECRET",
                "priority": 35,
                "enabled": True,
                "scope_type": "ALL",
                "scope_targets": [],
                "channels": ["FILE_TRANSFER", "WEB_UPLOAD", "IM_CHAT"],
                "condition_logic": "OR",
                "conditions": [
                    {"entity_code": "CLASSIFICATION_INTERNAL", "min_count": 1, "min_confidence": 0.75},
                    {"entity_code": "GOV_DOC_NO", "min_count": 1, "min_confidence": 0.8},
                ],
                "action": "WARN",
                "exceptions": {},
            },
        ],
    },
    {
        "key": "DEV",
        "name": "企业研发密钥与 AI 防投喂保护包",
        "description": "拦截阿里云/AWS/腾讯云 AK/SK、私钥、数据库密码连接串及 API Token 复制或上传至外部 AI 工具。",
        "policies": [
            {
                "name": "【研发/AI安全】拦截云密钥、私钥与生产数据库密码外发",
                "description": "防止研发人员误将生产 AK/SK、私钥或数据库连接串复制粘贴至外部大模型或即时通讯群聊。",
                "compliance_template": "DEV",
                "priority": 8,
                "enabled": True,
                "scope_type": "ALL",
                "scope_targets": [],
                "channels": ["CLIPBOARD", "FILE_TRANSFER", "WEB_UPLOAD", "IM_CHAT"],
                "condition_logic": "OR",
                "conditions": [
                    {"entity_code": "CLOUD_ACCESS_KEY", "min_count": 1, "min_confidence": 0.85},
                    {"entity_code": "PRIVATE_KEY", "min_count": 1, "min_confidence": 0.85},
                    {"entity_code": "DB_CONNECTION_STRING", "min_count": 1, "min_confidence": 0.85},
                    {"entity_code": "GIT_API_TOKEN", "min_count": 1, "min_confidence": 0.85},
                ],
                "action": "BLOCK",
                "exceptions": {},
            }
        ],
    },
]


def seed_database(db: Session) -> None:
    """Idempotently populate default users, groups, rules, compliance policies & demo data."""
    # 1. Default Users
    if not db.query(User).filter(User.username == "admin").first():
        db.add(
            User(
                username="admin",
                display_name="安全管理员",
                password_hash=hash_password("Admin@123456"),
                role="ADMIN",
                is_active=True,
            )
        )
    if not db.query(User).filter(User.username == "auditor").first():
        db.add(
            User(
                username="auditor",
                display_name="合规审计员",
                password_hash=hash_password("Audit@123456"),
                role="AUDITOR",
                is_active=True,
            )
        )

    # 2. Default Organization / Endpoint Groups
    default_groups = [
        ("默认终端组", "通用办公", "新注册未指定部门终端的默认分组"),
        ("财务与风控部", "财务部", "重点保护金融账户、薪资表及未公开财务报表"),
        ("核心研发部", "研发中心", "重点防护源代码、AK/SK 密钥、数据库连接串与 AI 外发"),
        ("政企客户服务部", "业务运营", "重点落实《个保法》客户身份证、手机号与地址防外泄"),
    ]
    group_map = {}
    for gname, dept, desc in default_groups:
        grp = db.query(AgentGroup).filter(AgentGroup.name == gname).first()
        if not grp:
            grp = AgentGroup(name=gname, department=dept, description=desc)
            db.add(grp)
            db.flush()
        group_map[gname] = grp

    # 3. Default POC Enrollment Token (predictable for instant POC scripts, rotatable anytime)
    if not db.query(EnrollmentToken).filter(EnrollmentToken.token == "poc-enroll-token-2026").first():
        db.add(
            EnrollmentToken(
                token="poc-enroll-token-2026",
                label="POC 极速演示默认接入令牌",
                group_id=group_map["默认终端组"].id,
                is_active=True,
            )
        )

    # 4. Sync 26 built-in sensitive rules
    for spec in get_builtin_rules():
        if not db.query(SensitiveType).filter(SensitiveType.code == spec.code).first():
            db.add(
                SensitiveType(
                    code=spec.code,
                    name=spec.name,
                    category=spec.category,
                    level=spec.level,
                    patterns=spec.patterns,
                    keywords=spec.keywords,
                    validator=spec.validator,
                    context_positive=spec.context_positive,
                    context_negative=spec.context_negative,
                    base_confidence=spec.base_confidence,
                    mask_keep_head=spec.mask_keep_head,
                    mask_keep_tail=spec.mask_keep_tail,
                    description=spec.description,
                    compliance_refs=spec.compliance_refs,
                    is_builtin=True,
                    enabled=True,
                )
            )
    db.commit()

    # 5. Seed initial Chinese compliance policies & initial PolicyRelease v1
    if db.query(Policy).count() == 0:
        for preset in COMPLIANCE_TEMPLATE_PRESETS:
            for pdata in preset["policies"]:
                db.add(Policy(**pdata, created_by="system"))
        db.commit()

    if db.query(PolicyRelease).count() == 0:
        compile_and_publish_release(
            db,
            published_by="system",
            changelog="初始化发布：内置《个保法 PIPL》、金融 JR/T 0197、《数安法/等保 2.0》及研发防泄密基线策略包",
        )

    # 6. Seed a few realistic demo incidents ONLY when incidents table is empty (great first-impression POC dashboard)
    if db.query(Incident).count() == 0:
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        demo_incidents = [
            Incident(
                id="inc-demo-001",
                agent_id=None,
                agent_hostname="FIN-WIN11-01",
                department="财务部",
                policy_id=3,
                policy_name="【JR/T 0197】金融银行卡/CVV与内部财务机密外发强隔离",
                policy_version=1,
                compliance_template="FINANCE",
                channel="USB_STORAGE",
                user_account="li.ming",
                process_name="explorer.exe",
                target_summary="2026Q1_全员薪资表与代发银行卡.xlsx",
                action_taken="QUARANTINE",
                severity="CRITICAL",
                matched_entities=[
                    {"entity_code": "BANK_CARD", "entity_name": "银行卡号（储蓄/信用卡）", "level": "L4", "count": 42},
                    {"entity_code": "FINANCIAL_REPORT_SECRET", "entity_name": "未公开财务报表与薪资机密", "level": "L3", "count": 1},
                ],
                masked_evidence="[银行卡号] ...工行代发卡号 [622202********4812] 金额... | [未公开财务报表] ...[全员**表] 严禁外传...",
                reason="命中策略「【JR/T 0197】金融银行卡/CVV与内部财务机密外发强隔离」，已自动移入安全隔离区",
                status="OPEN",
                occurred_at=now - timedelta(hours=2),
            ),
            Incident(
                id="inc-demo-002",
                agent_id=None,
                agent_hostname="RD-MACBOOK-08",
                department="研发中心",
                policy_id=6,
                policy_name="【研发/AI安全】拦截云密钥、私钥与生产数据库密码外发",
                policy_version=1,
                compliance_template="DEV",
                channel="CLIPBOARD",
                user_account="zhang.wei",
                process_name="Chrome",
                target_summary="剪贴板文本 (尝试粘贴至外部 Web 页面)",
                action_taken="BLOCK",
                severity="CRITICAL",
                matched_entities=[
                    {"entity_code": "CLOUD_ACCESS_KEY", "entity_name": "云厂商 AccessKey (阿里云/AWS/腾讯云)", "level": "L4", "count": 1},
                    {"entity_code": "DB_CONNECTION_STRING", "entity_name": "生产数据库连接串（含明文密码）", "level": "L4", "count": 1},
                ],
                masked_evidence="[云厂商 AccessKey] ...export ALIYUN_AK=[LTAI5t********9K2m] ... | [生产数据库连接串] ...[postgresql://********prod:5432]...",
                reason="命中策略「【研发/AI安全】拦截云密钥、私钥与生产数据库密码外发」，已实时清空剪贴板阻断外发",
                status="CONFIRMED",
                handled_by="admin",
                handler_note="已通知研发人员轮换测试环境 AK",
                handled_at=now - timedelta(hours=4),
                occurred_at=now - timedelta(hours=5),
            ),
            Incident(
                id="inc-demo-003",
                agent_id=None,
                agent_hostname="CS-UOS-12",
                department="业务运营",
                policy_id=1,
                policy_name="【个保法】禁止剪贴板/外发目录泄露公民身份证与医疗敏感信息",
                policy_version=1,
                compliance_template="PIPL",
                channel="FILE_TRANSFER",
                user_account="wang.fang",
                process_name="wechat",
                target_summary="VIP客户回访名单_2026.csv",
                action_taken="BLOCK",
                severity="CRITICAL",
                matched_entities=[
                    {"entity_code": "ID_CARD", "entity_name": "中国居民身份证号", "level": "L4", "count": 18},
                    {"entity_code": "MOBILE_PHONE", "entity_name": "中国大陆手机号", "level": "L3", "count": 18},
                ],
                masked_evidence="[中国居民身份证号] ...客户陈某 证件号 [110101********1234] 手机 [138****5678]...",
                reason="命中策略「【个保法】禁止剪贴板/外发目录泄露公民身份证与医疗敏感信息」，已阻断文件外发",
                status="OPEN",
                occurred_at=now - timedelta(days=1, hours=3),
            ),
            Incident(
                id="inc-demo-004",
                agent_id=None,
                agent_hostname="CS-WIN10-05",
                department="业务运营",
                policy_id=2,
                policy_name="【个保法】批量客户手机号/邮箱剪贴板外发自动脱敏",
                policy_version=1,
                compliance_template="PIPL",
                channel="CLIPBOARD",
                user_account="zhao.lin",
                process_name="DingTalk.exe",
                target_summary="剪贴板文本 (批量客户联系方式)",
                action_taken="MASK",
                severity="HIGH",
                matched_entities=[
                    {"entity_code": "MOBILE_PHONE", "entity_name": "中国大陆手机号", "level": "L3", "count": 5},
                ],
                masked_evidence="[中国大陆手机号] ...联系人 [139****2041]、[186****9910] 已自动打码回写...",
                reason="命中策略「【个保法】批量客户手机号/邮箱剪贴板外发自动脱敏」，终端已自动脱敏替换",
                status="APPROVED",
                handled_by="admin",
                handler_note="正常客服工单脱敏外发，符合规范",
                handled_at=now - timedelta(days=2),
                occurred_at=now - timedelta(days=2, hours=1),
            ),
        ]
        db.add_all(demo_incidents)
        db.commit()
