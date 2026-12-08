"""Multi-format document content extractor with size and safety guards."""

from __future__ import annotations

import csv
import io
import json
import zipfile
from pathlib import Path
from typing import Tuple

MAX_EXTRACT_BYTES = 50 * 1024 * 1024  # 50 MB default safety fuse
MAX_TEXT_CHARS = 500_000  # Prevent memory blowup on huge dumps

TEXT_EXTENSIONS = {
    ".txt", ".md", ".csv", ".tsv", ".json", ".jsonl", ".log", ".xml", ".yaml",
    ".yml", ".ini", ".conf", ".env", ".sql", ".py", ".js", ".ts", ".java",
    ".go", ".c", ".cpp", ".h", ".sh", ".html", ".htm", ".properties",
}


def _decode_bytes(raw: bytes) -> str:
    for enc in ("utf-8-sig", "utf-8", "gb18030", "gbk", "latin-1"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="ignore")


def _extract_docx(raw: bytes) -> str:
    try:
        from docx import Document  # type: ignore

        doc = Document(io.BytesIO(raw))
        parts = [p.text for p in doc.paragraphs if p.text.strip()]
        for table in doc.tables:
            for row in table.rows:
                cells = [c.text.strip() for c in row.cells if c.text.strip()]
                if cells:
                    parts.append(" | ".join(cells))
        return "\n".join(parts)
    except Exception as exc:
        return f"[DOCX解析降级: {exc}]"


def _extract_xlsx(raw: bytes) -> str:
    try:
        import openpyxl  # type: ignore

        wb = openpyxl.load_workbook(io.BytesIO(raw), read_only=True, data_only=True)
        lines = []
        for sheet_name in wb.sheetnames:
            ws = wb[sheet_name]
            lines.append(f"[Sheet: {sheet_name}]")
            row_count = 0
            for row in ws.iter_rows(values_only=True):
                vals = [str(v) for v in row if v is not None and str(v).strip() != ""]
                if vals:
                    lines.append(" | ".join(vals))
                row_count += 1
                if row_count >= 5000:
                    break
        wb.close()
        return "\n".join(lines)
    except Exception as exc:
        return f"[XLSX解析降级: {exc}]"


def _extract_pdf(raw: bytes) -> str:
    try:
        from pypdf import PdfReader  # type: ignore

        reader = PdfReader(io.BytesIO(raw))
        pages = []
        for idx, page in enumerate(reader.pages[:100]):
            txt = page.extract_text() or ""
            if txt.strip():
                pages.append(txt)
        return "\n".join(pages)
    except Exception as exc:
        return f"[PDF解析降级: {exc}]"


def _extract_csv(raw: bytes) -> str:
    text = _decode_bytes(raw)
    lines = []
    try:
        reader = csv.reader(io.StringIO(text))
        for idx, row in enumerate(reader):
            if idx >= 5000:
                break
            cleaned = [cell.strip() for cell in row if cell.strip()]
            if cleaned:
                lines.append(" | ".join(cleaned))
        return "\n".join(lines) if lines else text
    except Exception:
        return text


def _extract_zip(raw: bytes, depth: int = 0) -> str:
    if depth >= 2:
        return ""
    parts = []
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
            for info in zf.infolist()[:30]:
                if info.is_dir() or info.file_size > 10 * 1024 * 1024:
                    continue
                inner_bytes = zf.read(info.filename)
                inner_text, _ = extract_text_from_bytes(inner_bytes, info.filename, _depth=depth + 1)
                if inner_text.strip():
                    parts.append(f"[Archive: {info.filename}]\n{inner_text}")
    except Exception as exc:
        parts.append(f"[ZIP解析降级: {exc}]")
    return "\n".join(parts)


def extract_text_from_bytes(
    raw: bytes,
    filename: str = "content.txt",
    max_bytes: int = MAX_EXTRACT_BYTES,
    _depth: int = 0,
) -> Tuple[str, str]:
    """Extract UTF-8 text from uploaded/intercepted file bytes.

    Returns (extracted_text, detected_format).
    """
    if len(raw) > max_bytes:
        raise ValueError(f"文件大小 {len(raw)} 字节超过熔断阈值 {max_bytes} 字节")

    ext = Path(filename).suffix.lower()
    if ext == ".docx":
        text, fmt = _extract_docx(raw), "docx"
    elif ext in (".xlsx", ".xlsm"):
        text, fmt = _extract_xlsx(raw), "xlsx"
    elif ext == ".pdf":
        text, fmt = _extract_pdf(raw), "pdf"
    elif ext == ".csv":
        text, fmt = _extract_csv(raw), "csv"
    elif ext == ".zip":
        text, fmt = _extract_zip(raw, depth=_depth), "zip"
    elif ext == ".json":
        decoded = _decode_bytes(raw)
        try:
            obj = json.loads(decoded)
            text = json.dumps(obj, ensure_ascii=False, indent=1)
        except Exception:
            text = decoded
        fmt = "json"
    elif ext in TEXT_EXTENSIONS or ext == "":
        text, fmt = _decode_bytes(raw), ext.lstrip(".") or "text"
    else:
        # Best-effort text decode for unknown formats
        text, fmt = _decode_bytes(raw), ext.lstrip(".") or "binary"

    if len(text) > MAX_TEXT_CHARS:
        text = text[:MAX_TEXT_CHARS]
    return text, fmt


def extract_text_from_file(
    file_path: str | Path,
    max_bytes: int = MAX_EXTRACT_BYTES,
) -> Tuple[str, str]:
    path = Path(file_path)
    size = path.stat().st_size
    if size > max_bytes:
        raise ValueError(f"文件 {path.name} 大小 {size} 字节超过熔断上限 {max_bytes} 字节")
    return extract_text_from_bytes(path.read_bytes(), filename=path.name, max_bytes=max_bytes)
