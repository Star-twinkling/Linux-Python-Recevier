from __future__ import annotations

import traceback
from typing import Any

from analysis.drain_manager import extract_message, get_drain_manager
from config import debug_log
from parsers.email import parse_log as parse_email_log
from parsers.file import parse_log as parse_file_log
from parsers.http import parse_log as parse_http_log
from parsers.logon import parse_log as parse_logon


drain_manager = get_drain_manager()


def _extract_log_type(payload: dict[str, Any]) -> str:
    candidates = [
        payload.get("log_type"),
        payload.get("type"),
        payload.get("event_type"),
    ]

    fields = payload.get("fields")
    if isinstance(fields, dict):
        candidates.extend([fields.get("log_type"), fields.get("type"), fields.get("event_type")])

    event = payload.get("event")
    if isinstance(event, dict):
        candidates.extend([event.get("log_type"), event.get("category"), event.get("dataset")])

    for candidate in candidates:
        value = str(candidate or "").strip().lower()
        if value:
            if value == "mail":
                return "email"
            return value
    return ""


def _is_mail_message(payload: dict[str, Any]) -> bool:
    message = extract_message(payload)
    return message.startswith("[mail]")


def fallback_unknown_log(raw_log: dict[str, Any], reason: str) -> dict[str, Any]:
    message = extract_message(raw_log)
    print(f"[dispatcher] fallback to drain because {reason}")
    drain_manager.save_failed_log(
        message=message,
        raw_log=raw_log,
        source="unknown_log_type",
        log_type="unknown",
        reason=reason,
    )
    result = drain_manager.add_log(
        message=message,
        raw_log=raw_log,
        source="unknown_log_type",
        log_type="unknown",
        reason=reason,
    )
    return {
        "parse_status": "fallback",
        "source": "unknown_log_type",
        "log_type": "unknown",
        "reason": reason,
        "drain_result": result,
    }


def fallback_parse_failed(raw_log: dict[str, Any], parser_name: str, reason: str) -> dict[str, Any]:
    message = extract_message(raw_log)
    source = f"{parser_name}_parse_failed"
    print(f"[dispatcher] fallback to drain because parser={parser_name}, reason={reason}")
    drain_manager.save_failed_log(
        message=message,
        raw_log=raw_log,
        source=source,
        log_type=parser_name,
        reason=reason,
    )
    result = drain_manager.add_log(
        message=message,
        raw_log=raw_log,
        source=source,
        log_type=parser_name,
        reason=reason,
    )
    return {
        "parse_status": "fallback",
        "source": source,
        "log_type": parser_name,
        "reason": reason,
        "drain_result": result,
    }


def dispatch_log(payload: dict[str, Any]) -> dict[str, Any] | None:
    print("[dispatcher] entered")
    log_type = _extract_log_type(payload)
    print(f"[dispatcher] resolved log_type={log_type or 'unknown'}")
    debug_log("dispatcher", f"payload_keys={sorted(payload.keys())}")

    try:
        if _is_mail_message(payload) or log_type == "email":
            print("[dispatcher] selected parser=email")
            return parse_email_log(payload)
        if log_type == "logon":
            print("[dispatcher] selected parser=logon")
            return parse_logon(payload)
        if log_type == "file":
            print("[dispatcher] selected parser=file")
            return parse_file_log(payload)
        if log_type == "http":
            print("[dispatcher] selected parser=http")
            return parse_http_log(payload)
        return fallback_unknown_log(payload, reason="unrecognized or missing log_type")
    except Exception as exc:
        print(f"[dispatcher] exception while routing log_type={log_type or 'unknown'} error={exc}")
        print(traceback.format_exc())
        return fallback_unknown_log(payload, reason=f"dispatcher_exception: {exc}")
