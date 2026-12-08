"""Unit tests for DLP Detection Engine v2 (Chinese boundaries, checksums, docs, policies, regex assistant)."""

from __future__ import annotations

import io
import openpyxl
from docx import Document

from dlp_engine.builtin_rules import get_builtin_rules
from dlp_engine.detector import DLPDetector
from dlp_engine.extractor import extract_text_from_bytes
from dlp_engine.policy_evaluator import PolicyEvaluator
from dlp_engine.regex_assistant import check_redos_safety, generate_regex_from_samples
from dlp_engine.validators import validate_bank_card, validate_cn_id_card, validate_social_credit_code


def _make_valid_id_card(body17: str = "11010119900307123") -> str:
    weights = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2]
    check_map = "10X98765432"
    checksum = sum(int(body17[i]) * weights[i] for i in range(17)) % 11
    return body17 + check_map[checksum]


def _make_valid_bank_card(prefix15: str = "622202123456789") -> str:
    # Build 16-digit Luhn valid card
    digits = [int(c) for c in prefix15]
    # Compute check digit for position 0 from right (so prefix digits are at indices 1..15)
    total = 0
    for idx, d in enumerate(reversed(digits), start=1):
        val = d * 2 if idx % 2 == 1 else d
        if val > 9:
            val -= 9
        total += val
    check = (10 - (total % 10)) % 10
    return prefix15 + str(check)


def test_chinese_mixed_boundary_and_lowercase_x_id_card():
    # Find an ID ending in X and test lowercase x embedded directly in Chinese text
    id_with_x = None
    for seq in range(100, 200):
        cand = _make_valid_id_card(f"11010119900307{seq}")
        if cand.endswith("X"):
            id_with_x = cand.lower()
            break
    assert id_with_x is not None
    assert validate_cn_id_card(id_with_x)

    # Embedded directly between Chinese characters (the original openDLP `\b` regex failed here!)
    text = f"客户张三身份证号{id_with_x}请立即核实，联系电话13812345678谢谢"
    detector = DLPDetector()
    res = detector.detect(text)

    codes = [m.entity_code for m in res.matches]
    assert "ID_CARD" in codes
    assert "MOBILE_PHONE" in codes
    # Verify masking does not leak full plaintext
    assert id_with_x not in res.masked_text
    assert "13812345678" not in res.masked_text


def test_false_positive_rejection_invalid_checksum():
    invalid_id = "110101199003071230"  # wrong check digit
    if validate_cn_id_card(invalid_id):
        invalid_id = "110101199003071231"
    invalid_card = "6222021234567890"
    if validate_bank_card(invalid_card):
        invalid_card = "6222021234567891"

    detector = DLPDetector()
    res = detector.detect(f"测试编号 {invalid_id} 和伪造卡号 {invalid_card}")
    codes = {m.entity_code for m in res.matches}
    assert "ID_CARD" not in codes
    assert "BANK_CARD" not in codes


def test_multi_entity_finance_and_dev_secrets():
    card = _make_valid_bank_card()
    assert validate_bank_card(card)
    assert validate_social_credit_code("91350100M000100Y43")

    sample = (
        f"绝密★ 内部财务报表：收款银行卡 {card}，统一社会信用代码 91350100M000100Y43，"
        f"阿里云AK LTAI5t9xK8mNpQrStUvWxYz1，数据库连接 postgresql://admin:SuperSecret123@10.0.1.5:5432/prod"
    )
    detector = DLPDetector()
    res = detector.detect(sample)
    codes = set(res.entity_counts.keys())
    assert {"CLASSIFICATION_TOP_SECRET", "BANK_CARD", "SOCIAL_CREDIT_CODE", "CLOUD_ACCESS_KEY", "DB_CONNECTION_STRING"}.issubset(codes)
    assert res.highest_level == "L4"
    # Verify adjacent-entity redaction: no snippet may leak another entity's plaintext
    for m in res.matches:
        assert card not in m.context_snippet
        assert "LTAI5t9xK8mNpQrStUvWxYz1" not in m.context_snippet
        assert "SuperSecret123" not in m.context_snippet


def test_docx_and_xlsx_extraction_and_detection():
    valid_id = _make_valid_id_card()

    # Create in-memory DOCX
    doc = Document()
    doc.add_paragraph(f"员工户籍登记表：身份证 {valid_id}")
    docx_buf = io.BytesIO()
    doc.save(docx_buf)
    docx_text, fmt = extract_text_from_bytes(docx_buf.getvalue(), "hr_list.docx")
    assert fmt == "docx"
    assert valid_id in docx_text

    # Create in-memory XLSX
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.append(["姓名", "银行卡号"])
    card = _make_valid_bank_card()
    ws.append(["李明", card])
    xlsx_buf = io.BytesIO()
    wb.save(xlsx_buf)
    xlsx_text, fmt2 = extract_text_from_bytes(xlsx_buf.getvalue(), "payroll.xlsx")
    assert fmt2 == "xlsx"
    assert card in xlsx_text


def test_policy_evaluator_and_whitelist_exceptions():
    valid_id = _make_valid_id_card()
    bundle = {
        "version": 3,
        "sensitive_types": [r.to_dict() for r in get_builtin_rules()],
        "policies": [
            {
                "id": 1,
                "name": "个保法身份证拦截",
                "compliance_template": "PIPL",
                "priority": 10,
                "enabled": True,
                "channels": ["CLIPBOARD", "FILE_TRANSFER"],
                "condition_logic": "OR",
                "conditions": [{"entity_code": "ID_CARD", "min_count": 1, "min_confidence": 0.8}],
                "action": "BLOCK",
                "exceptions": {"ignore_keywords": ["【公开脱敏样例】"]},
            }
        ],
    }
    ev = PolicyEvaluator(bundle)

    # Normal text -> BLOCK
    r1 = ev.evaluate(f"客户身份证：{valid_id}", channel="CLIPBOARD")
    assert r1.matched is True
    assert r1.action == "BLOCK"
    assert r1.severity == "CRITICAL"
    assert valid_id not in r1.masked_evidence

    # Whitelisted keyword -> ALLOW
    r2 = ev.evaluate(f"【公开脱敏样例】身份证：{valid_id}", channel="CLIPBOARD")
    assert r2.matched is False
    assert r2.action == "ALLOW"

    # Unmonitored channel -> ALLOW
    r3 = ev.evaluate(f"客户身份证：{valid_id}", channel="PRINT")
    assert r3.matched is False


def test_smart_regex_assistant():
    res = generate_regex_from_samples(
        positives=["HT-2026-0001", "HT-2026-0042", "HT-2026-9981"],
        negatives=["ORD-2026-0001", "HT-26-01", "hello world"],
    )
    assert res["redos_safe"] is True
    assert res["precision"] == 1.0
    assert res["recall"] == 1.0

    safe, _ = check_redos_safety(r"(a+)+$")
    assert safe is False
