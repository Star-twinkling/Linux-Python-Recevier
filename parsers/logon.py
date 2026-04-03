from __future__ import annotations

import csv
import os
import re
import traceback
from datetime import datetime
from typing import Any

from analysis.drain_manager import extract_message, get_drain_manager
from config import LOGON_CSV, debug_log
from utils.id_utils import generate_id

try:
    from utils.csv_utils import append_row as _append_row
except ImportError:
    _append_row = None


LOGON_FIELDS = ["id", "date", "user", "pc", "activity"]
LOGIN_TIME_PATTERN = re.compile(
    r"\b([A-Z][a-z]{2}\s+[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\d{4})\b"
)
SKIP_PREFIXES = ("reboot", "shutdown", "wtmp", "btmp", "runlevel")

drain_manager = get_drain_manager()


def _debug(message: str) -> None:
    debug_log("logon", message)


def _ensure_parent_dir(path: str) -> None:
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)


def _append_logon_row(row: dict[str, Any]) -> None:
    abs_path = os.path.abspath(LOGON_CSV)
    print(f"[logon] write path={abs_path}")
    _debug(f"write path={abs_path}")
    _ensure_parent_dir(abs_path)

    if _append_row is not None:
        _append_row(abs_path, LOGON_FIELDS, row)
        return

    file_exists = os.path.exists(abs_path)
    with open(abs_path, "a", newline="", encoding="utf-8-sig") as file_obj:
        writer = csv.DictWriter(file_obj, fieldnames=LOGON_FIELDS)
        if not file_exists:
            writer.writeheader()
        writer.writerow({field: row.get(field, "") for field in LOGON_FIELDS})


def _normalize_spaces(value: str) -> str:
    return " ".join(value.split())


def _parse_login_time(value: str) -> str | None:
    try:
        normalized = _normalize_spaces(value)
        dt = datetime.strptime(normalized, "%a %b %d %H:%M:%S %Y")
        return dt.strftime("%Y-%m-%d %H:%M:%S")
    except ValueError as exc:
        print(f"[logon] skip reason=login time parse failed raw={value} normalized={_normalize_spaces(value)} error={exc}")
        return None


def _build_rows(user: str, pc: str, session_text: str) -> list[dict[str, str]]:
    matches = LOGIN_TIME_PATTERN.findall(session_text)
    print(f"[logon] regex matches={matches}")
    if not matches:
        print(f"[logon] skip reason=no login time match session_text={session_text}")
        return []

    rows = []
    login_time = _parse_login_time(matches[0])
    if not login_time:
        return []

    rows.append({
        "id": generate_id(),
        "date": login_time,
        "user": user,
        "pc": pc,
        "activity": "Logon",
    })

    has_closed_session = " - " in session_text and len(matches) >= 2 and "still logged in" not in session_text.lower()
    print(f"[logon] has_closed_session={has_closed_session}")
    if has_closed_session:
        logoff_time = _parse_login_time(matches[1])
        if logoff_time:
            rows.append({
                "id": generate_id(),
                "date": logoff_time,
                "user": user,
                "pc": pc,
                "activity": "Logoff",
            })
        else:
            print(f"[logon] skip reason=logoff time parse failed value={matches[1]}")

    return rows


def _fallback(raw_log: Any, message: str, reason: str) -> dict[str, Any]:
    drain_manager.save_failed_log(
        message=message,
        raw_log=raw_log,
        source="logon_parse_failed",
        log_type="logon",
        reason=reason,
    )
    drain_result = drain_manager.add_log(
        message=message,
        raw_log=raw_log,
        source="logon_parse_failed",
        log_type="logon",
        reason=reason,
    )
    print(f"[logon] parse failed, sent to drain reason={reason} drain_result={drain_result}")
    return {
        "csv_type": "logon",
        "parse_status": "fallback",
        "reason": reason,
        "drain_result": drain_result,
    }


def parse_log(raw_log: dict[str, Any]) -> list[dict[str, Any]] | dict[str, Any] | None:
    print("[logon] parser entered")
    print(f"[logon] raw_log={raw_log}")
    try:
        message = extract_message(raw_log)
        print(f"[logon] raw message={message}")
        if not message:
            print("[logon] skip reason=empty message")
            return _fallback(raw_log, message, "empty_message")

        has_separator = "|" in message
        print(f"[logon] message contains pipe={has_separator}")
        if not has_separator:
            print("[logon] skip reason=missing separator |")
            return _fallback(raw_log, message, "missing_separator")

        pc_part, session_part = message.split("|", 1)
        pc = pc_part.strip()
        session_text = session_part.strip()
        print(f"[logon] session_text={session_text}")
        if not pc or not session_text:
            print(f"[logon] skip reason=missing pc or session text pc={pc} session_text={session_text}")
            return _fallback(raw_log, message, "missing_pc_or_session_text")

        lowered = session_text.lower()
        skip_prefix_matched = lowered.startswith(SKIP_PREFIXES)
        print(f"[logon] skip_prefix_matched={skip_prefix_matched} prefixes={SKIP_PREFIXES}")
        if skip_prefix_matched:
            return _fallback(raw_log, message, f"skip_prefix_matched:{session_text.split()[0]}")

        parts = session_text.split()
        if len(parts) < 2:
            print(f"[logon] skip reason=session text too short session_text={session_text}")
            return _fallback(raw_log, message, "session_text_too_short")

        user = parts[0].strip()
        if not user or user.lower().startswith(SKIP_PREFIXES):
            print(f"[logon] skip reason=invalid user user={user}")
            return _fallback(raw_log, message, f"invalid_user:{user}")

        rows = _build_rows(user, pc, session_text)
        print(f"[logon] built rows={rows}")
        if not rows:
            print("[logon] skip reason=rows empty after build")
            return _fallback(raw_log, message, "build_rows_empty")

        for row in rows:
            _append_logon_row(row)
        return {
            "csv_type": "logon",
            "parse_status": "parsed",
            "rows": rows,
        }
    except Exception as exc:
        print(f"[logon] exception: {exc}")
        print(traceback.format_exc())
        message = extract_message(raw_log)
        return _fallback(raw_log, message, f"exception: {exc}")
