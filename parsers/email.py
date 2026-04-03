from __future__ import annotations

import json
import traceback
from datetime import datetime
from typing import Any

from analysis.drain_manager import get_drain_manager
from config import EMAIL_CSV
from utils.csv_utils import append_row
from utils.id_utils import generate_id

EMAIL_FIELDS = ["id", "date", "user", "pc", "to", "cc", "bcc", "from", "size", "attachments"]
drain_manager = get_drain_manager()


def _normalize_datetime(value: str) -> str | None:
    text = (value or "").strip()
    if not text:
        return None

    try:
        return datetime.fromisoformat(text).strftime("%Y-%m-%d %H:%M:%S")
    except ValueError:
        pass

    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(text, fmt).strftime("%Y-%m-%d %H:%M:%S")
        except ValueError:
            continue
    return None


def _extract_addresses(items: Any) -> str:
    if not isinstance(items, list):
        return ""

    addresses: list[str] = []
    for item in items:
        if isinstance(item, dict):
            address = str(item.get("Address") or "").strip()
            if address:
                addresses.append(address)
    return ";".join(addresses)


def _fallback(raw_log: dict[str, Any], reason: str) -> dict[str, Any]:
    message = str(raw_log.get("message") or "").strip()
    print(f"[email] parse failed, sent to drain reason={reason}")
    drain_manager.save_failed_log(
        message=message,
        raw_log=raw_log,
        source="email_parse_failed",
        log_type="email",
        reason=reason,
    )
    drain_result = drain_manager.add_log(
        message=message,
        raw_log=raw_log,
        source="email_parse_failed",
        log_type="email",
        reason=reason,
    )
    return {
        "csv_type": "email",
        "row": None,
        "parse_status": "failed",
        "error": reason,
        "drain_result": drain_result,
    }


def parse_log(raw_log: dict[str, Any]) -> dict[str, Any]:
    try:
        print("[email] parser entered")
        message = str(raw_log.get("message") or "").strip()
        if not message:
            return _fallback(raw_log, "empty message")

        payload = json.loads(message)
        if not isinstance(payload, dict):
            return _fallback(raw_log, "message is not a JSON object")

        from_info = payload.get("From") or {}
        from_address = str(from_info.get("Address") or "").strip() if isinstance(from_info, dict) else ""
        date_value = _normalize_datetime(str(payload.get("Created") or ""))
        pc = str(payload.get("pc") or "").strip()

        row = {
            "id": generate_id(),
            "date": date_value or "",
            "user": from_address,
            "pc": pc,
            "to": _extract_addresses(payload.get("To")),
            "cc": _extract_addresses(payload.get("Cc")),
            "bcc": _extract_addresses(payload.get("Bcc")),
            "from": from_address,
            "size": str(payload.get("Size") if payload.get("Size") is not None else ""),
            "attachments": str(payload.get("Attachments") if payload.get("Attachments") is not None else ""),
        }

        if not row["date"] or not row["user"] or not row["pc"]:
            return _fallback(raw_log, "required fields missing in email payload")

        append_row(EMAIL_CSV, EMAIL_FIELDS, row)
        print(f"[email] parsed row -> {row}")
        return {"csv_type": "email", "row": row, "parse_status": "ok", "error": None}
    except Exception as exc:
        print(f"[email] exception: {exc}")
        print(traceback.format_exc())
        return _fallback(raw_log, f"exception: {exc}")
