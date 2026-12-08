"""Mathematical and dictionary validators for high-precision DLP detection.

Preserves and improves all domestic Chinese validation algorithms from openDLP
(fixing case sensitivity on ID card 'x'/'X', handling whitespace/hyphens cleanly,
and loading openDLP's bundled code dictionaries when available).
"""

from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path
from typing import Callable, Dict, Set

# Reuse openDLP's existing Chinese domain resource files when present
_RESOURCE_DIR = (
    Path(__file__).resolve().parent.parent
    / "opendlp"
    / "sensitive_analyze"
    / "entity_recognize"
    / "predefined_recognizer"
    / "rule_recognizer"
    / "resources"
)


def _load_mobile_prefixes() -> Set[str]:
    path = _RESOURCE_DIR / "mobile-phone-code.json"
    if path.exists():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            prefixes: Set[str] = set()
            for values in data.values():
                prefixes.update(str(v) for v in values)
            # Ensure newer 19x prefixes are also covered
            prefixes.update({"190", "191", "192", "193", "195", "196", "197", "198", "199"})
            return prefixes
        except Exception:
            pass
    return {
        "130", "131", "132", "133", "134", "135", "136", "137", "138", "139",
        "145", "147", "149", "150", "151", "152", "153", "155", "156", "157",
        "158", "159", "162", "165", "166", "167", "170", "171", "172", "173",
        "175", "176", "177", "178", "180", "181", "182", "183", "184", "185",
        "186", "187", "188", "189", "190", "191", "192", "193", "195", "196",
        "197", "198", "199",
    }


def _load_telephone_area_codes() -> Set[str]:
    path = _RESOURCE_DIR / "telephone-code.json"
    if path.exists():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            codes: Set[str] = set()
            for values in data.values():
                if isinstance(values, list):
                    codes.update(str(v) for v in values)
                elif isinstance(values, dict):
                    codes.update(str(v) for v in values.values())
            if codes:
                return codes
        except Exception:
            pass
    return {"010", "020", "021", "022", "023", "024", "025", "027", "028", "029", "0755", "0571"}


def _load_postcode_prefixes() -> Set[str]:
    path = _RESOURCE_DIR / "postcode-province.json"
    if path.exists():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            return {str(k) for k in data.keys()}
        except Exception:
            pass
    return set()


_MOBILE_PREFIXES = _load_mobile_prefixes()
_TELEPHONE_CODES = _load_telephone_area_codes()
_POSTCODE_PREFIXES = _load_postcode_prefixes()

_VALID_ID_PROVINCES = {
    "11", "12", "13", "14", "15", "21", "22", "23",
    "31", "32", "33", "34", "35", "36", "37",
    "41", "42", "43", "44", "45", "46",
    "50", "51", "52", "53", "54",
    "61", "62", "63", "64", "65",
    "71", "81", "82", "91",
}


def validate_cn_id_card(value: str) -> bool:
    """Validate 18-digit Chinese Resident ID Card (GB 11643-1999)."""
    code = value.strip().upper()
    if len(code) != 18 or not code[:17].isdigit():
        return False
    if code[:2] not in _VALID_ID_PROVINCES:
        return False
    year = int(code[6:10])
    month = int(code[10:12])
    day = int(code[12:14])
    if year < 1900 or year > 2099 or month < 1 or month > 12:
        return False
    days_in_month = 31
    if month in (4, 6, 9, 11):
        days_in_month = 30
    elif month == 2:
        is_leap = (year % 400 == 0) or (year % 4 == 0 and year % 100 != 0)
        days_in_month = 29 if is_leap else 28
    if day < 1 or day > days_in_month:
        return False

    weights = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2]
    check_map = "10X98765432"
    checksum = sum(int(code[i]) * weights[i] for i in range(17)) % 11
    return check_map[checksum] == code[17]


def validate_bank_card(value: str) -> bool:
    """Validate bank card number via Luhn algorithm + common BIN prefix check."""
    digits = re.sub(r"[\s-]", "", value)
    if not digits.isdigit() or not (16 <= len(digits) <= 19):
        return False
    # Exclude valid Chinese ID cards (18 digits) from being misclassified as bank cards
    if len(digits) == 18 and validate_cn_id_card(digits):
        return False
    # Major card networks: UnionPay (62), Visa (4), MasterCard (51-55/22-27), JCB (35), AMEX (34/37)
    if not (
        digits.startswith(("62", "4", "51", "52", "53", "54", "55", "35", "34", "37", "60", "65"))
    ):
        return False

    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def validate_mobile_phone(value: str) -> bool:
    """Validate Chinese mainland mobile phone prefix."""
    cleaned = re.sub(r"[\s-]", "", value)
    for prefix in ("(+86)", "+86", "86"):
        if cleaned.startswith(prefix) and len(cleaned) - len(prefix) == 11:
            cleaned = cleaned[len(prefix):]
            break
    if len(cleaned) != 11 or not cleaned.isdigit() or not cleaned.startswith("1"):
        return False
    return (cleaned[:3] in _MOBILE_PREFIXES) or (cleaned[:4] in _MOBILE_PREFIXES)


def validate_telephone(value: str) -> bool:
    """Validate Chinese landline area code + number."""
    cleaned = value.strip()
    m = re.match(r"^\(?(\d{3,4})\)?[-\s]?(\d{7,8})$", cleaned)
    if not m:
        return False
    area = m.group(1)
    return area.startswith("0") and (not _TELEPHONE_CODES or area in _TELEPHONE_CODES or len(area) in (3, 4))


def validate_social_credit_code(value: str) -> bool:
    """Validate 18-char Unified Social Credit Code (GB 32100-2015)."""
    code = value.strip().upper()
    if len(code) != 18:
        return False
    charset = "0123456789ABCDEFGHJKLMNPQRTUWXY"
    if any(ch not in charset for ch in code):
        return False
    if code[0] not in {"1", "5", "9", "Y"}:
        return False
    weights = [1, 3, 9, 27, 19, 26, 16, 17, 20, 29, 25, 13, 8, 24, 10, 30, 28]
    total = sum(charset.index(code[i]) * weights[i] for i in range(17))
    rem = 31 - (total % 31)
    if rem == 31:
        rem = 0
    return charset[rem] == code[17]


def validate_ipv4(value: str) -> bool:
    try:
        ipaddress.IPv4Address(value.strip())
        return True
    except ValueError:
        return False


def validate_ipv6(value: str) -> bool:
    try:
        addr = ipaddress.IPv6Address(value.strip())
        return ":" in str(addr) and len(value.strip()) >= 4
    except ValueError:
        return False


def validate_postcode(value: str) -> bool:
    code = value.strip()
    if len(code) != 6 or not code.isdigit():
        return False
    if _POSTCODE_PREFIXES:
        return code[:2] in _POSTCODE_PREFIXES
    return code[0] in "012345678"


def validate_non_trivial_secret(value: str) -> bool:
    """Reject obvious placeholder secrets like 'AKIAXXXXXXXXXXXXXXXX'."""
    val = value.strip()
    if len(val) < 12:
        return False
    unique_chars = len(set(val))
    return unique_chars >= 5


VALIDATOR_REGISTRY: Dict[str, Callable[[str], bool]] = {
    "cn_id_card": validate_cn_id_card,
    "bank_card": validate_bank_card,
    "mobile_phone": validate_mobile_phone,
    "telephone": validate_telephone,
    "social_credit_code": validate_social_credit_code,
    "ipv4": validate_ipv4,
    "ipv6": validate_ipv6,
    "postcode": validate_postcode,
    "non_trivial_secret": validate_non_trivial_secret,
}


def run_validator(name: str | None, value: str) -> bool:
    if not name:
        return True
    fn = VALIDATOR_REGISTRY.get(name)
    if fn is None:
        return True
    try:
        return bool(fn(value))
    except Exception:
        return False
