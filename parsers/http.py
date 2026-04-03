from __future__ import annotations

import ast
import csv
import os
import re
import traceback
import uuid
from typing import Any

from analysis.drain_manager import extract_message, get_drain_manager
from config import HTTP_CSV, debug_log

try:
    from utils.csv_utils import append_row as _append_row
except ImportError:
    _append_row = None


HTTP_FIELDS = ["id", "date", "user", "pc", "url"]
RAW_LINE_PATTERN = re.compile(r"^\[[^\]]+\]\s*(\{.*\})\s*$")
HTTP_URL_PATTERN = re.compile(r"\b(?:GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH)\s+(https?://[^\s]+)", re.IGNORECASE)
CONNECT_PATTERN = re.compile(r"\bCONNECT\s+([^\s]+)", re.IGNORECASE)
USER_PATTERN = re.compile(r"(?:^|\s)linux_user=([^\s]+)")
PC_PATTERN = re.compile(r"(?:^|\s)pc=([^\s]+)")

drain_manager = get_drain_manager()


def _debug(message: str) -> None:
    debug_log("http", message)


def _ensure_parent_dir(path: str) -> None:
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)


def _append_http_row(row: dict[str, Any]) -> None:
    abs_path = os.path.abspath(HTTP_CSV)
    print(f"[http] write path={abs_path}")
    _debug(f"write path={abs_path}")
    _ensure_parent_dir(abs_path)

    if _append_row is not None:
        _append_row(abs_path, HTTP_FIELDS, row)
        return

    file_exists = os.path.exists(abs_path)
    with open(abs_path, "a", newline="", encoding="utf-8-sig") as file_obj:
        writer = csv.DictWriter(file_obj, fieldnames=HTTP_FIELDS)
        if not file_exists:
            writer.writeheader()
        writer.writerow({field: row.get(field, "") for field in HTTP_FIELDS})


def _parse_outer_payload(raw_log: Any) -> dict[str, Any] | None:
    if isinstance(raw_log, dict):
        return raw_log

    text = str(raw_log or "").strip()
    if not text:
        print("[http] skip reason=empty input")
        return None

    match = RAW_LINE_PATTERN.match(text)
    if not match:
        print("[http] skip reason=raw line prefix did not match expected [time] {dict} format")
        return None

    try:
        payload = ast.literal_eval(match.group(1))
    except (ValueError, SyntaxError) as exc:
        print(f"[http] skip reason=outer dict parse failed: {exc}")
        return None

    if not isinstance(payload, dict):
        print("[http] skip reason=parsed outer payload is not a dict")
        return None
    return payload


def _extract_user(message: str) -> str:
    match = USER_PATTERN.search(message)
    return match.group(1).strip() if match else ""


def _extract_pc(message: str, payload: dict[str, Any]) -> str:
    match = PC_PATTERN.search(message)
    if match:
        return match.group(1).strip()

    host = payload.get("host")
    if isinstance(host, dict):
        return str(host.get("name") or "").strip()
    return ""


def _extract_url(message: str) -> str:
    http_match = HTTP_URL_PATTERN.search(message)
    if http_match:
        return http_match.group(1).strip()

    connect_match = CONNECT_PATTERN.search(message)
    if connect_match:
        return f"https://{connect_match.group(1).strip()}"

    return ""


def _fallback(raw_log: Any, message: str, reason: str) -> dict[str, Any]:
    drain_manager.save_failed_log(
        message=message,
        raw_log=raw_log,
        source="http_parse_failed",
        log_type="http",
        reason=reason,
    )
    drain_result = drain_manager.add_log(
        message=message,
        raw_log=raw_log,
        source="http_parse_failed",
        log_type="http",
        reason=reason,
    )
    print(f"[http] parse failed, sent to drain reason={reason} drain_result={drain_result}")
    return {
        "csv_type": "http",
        "parse_status": "fallback",
        "reason": reason,
        "drain_result": drain_result,
    }


def parse_log(raw_log: Any) -> dict[str, Any] | None:
    print("[http] parser entered")
    print(f"[http] raw_log={raw_log}")
    try:
        payload = _parse_outer_payload(raw_log)
        message = extract_message(payload if payload is not None else raw_log)
        print(f"[http] raw message={message}")

        if not payload:
            return _fallback(raw_log, message, "payload_parse_failed")
        if not message:
            print("[http] skip reason=message field missing")
            return _fallback(raw_log, message, "message_missing")

        print("[http] parse steps=extract_url,user,pc")
        url = _extract_url(message)
        if not url:
            print(f"[http] skip reason=url extraction failed message={message}")
            return _fallback(payload, message, "url_extraction_failed")

        row = {
            "id": str(uuid.uuid4()),
            "date": str(payload.get("@timestamp") or payload.get("timestamp") or "").strip(),
            "user": _extract_user(message),
            "pc": _extract_pc(message, payload),
            "url": url,
        }
        print(f"[http] built rows={[row]}")
        _append_http_row(row)
        return {
            "csv_type": "http",
            "parse_status": "parsed",
            "row": row,
        }
    except Exception as exc:
        print(f"[http] exception: {exc}")
        print(traceback.format_exc())
        message = extract_message(raw_log)
        return _fallback(raw_log, message, f"exception: {exc}")
