import re
import traceback
import uuid
from typing import Any

from config import FILE_CSV
from utils.csv_utils import append_row

FILE_FIELDS = ["id", "date", "user", "pc", "filepath", "filename", "activity"]
AUDIT_BUFFER: dict[str, dict[str, str]] = {}


def _extract_event_id(message: str) -> str:
    match = re.search(r'audit\(([\d\.]+:\d+)\)', message)
    return match.group(1) if match else ""


def _extract_username(message: str) -> str:
    match = re.search(r'username="([^"]+)"', message)
    return match.group(1) if match else ""


def _extract_auid(message: str) -> str:
    match = re.search(r'auid=([^\s]+)', message)
    return match.group(1) if match else ""


def _extract_comm(message: str) -> str:
    match = re.search(r'comm="([^"]+)"', message)
    return match.group(1) if match else ""


def _extract_cwd(message: str) -> str:
    match = re.search(r'cwd="([^"]+)"', message)
    return match.group(1) if match else ""


def _extract_item_index(message: str) -> int | None:
    match = re.search(r'item=(\d+)', message)
    return int(match.group(1)) if match else None


def _extract_path_name(message: str) -> str:
    match = re.search(r'name="([^"]+)"', message)
    return match.group(1) if match else ""


def _extract_nametype(message: str) -> str:
    match = re.search(r'nametype=([A-Z_]+)', message)
    return match.group(1) if match else ""


def _infer_activity(comm: str, nametype: str) -> str:
    comm = (comm or "").lower()
    nametype = (nametype or "").upper()

    if nametype == "CREATE" or comm == "touch":
        return "create"
    if nametype == "DELETE" or comm == "rm":
        return "delete"
    if comm == "chmod":
        return "chmod"
    if comm in {"mv", "rename"}:
        return "rename"
    if comm == "cp":
        return "copy"
    if comm in {"cat", "vi", "vim", "nano", "echo", "sed"}:
        return "modify"
    if nametype == "NORMAL":
        return "modify"
    return "unknown"


def _should_flush(event: dict[str, str]) -> bool:
    return bool(event.get("filename"))


def _safe_host_name(payload: dict[str, Any]) -> str:
    host = payload.get("host")
    if isinstance(host, dict):
        return str(host.get("name") or "")
    return ""


def parse_log(payload: dict[str, Any]) -> dict[str, Any] | None:
    try:
        print("[file] parser entered")
        if not isinstance(payload, dict):
            print("[file] skip reason=payload is not a dict")
            return {"parse_status": "skipped", "reason": "payload is not a dict"}

        message = str(payload.get("message") or "")
        if not message:
            print("[file] skip reason=empty message")
            return {"parse_status": "skipped", "reason": "empty message"}

        date = str(payload.get("@timestamp") or payload.get("timestamp") or "")
        pc = _safe_host_name(payload)
        event_id = _extract_event_id(message)
        if not event_id:
            print("[file] skip reason=no audit event id")
            return {"parse_status": "skipped", "reason": "no audit event id"}

        if event_id not in AUDIT_BUFFER:
            AUDIT_BUFFER[event_id] = {
                "date": date,
                "user": "",
                "pc": pc,
                "cwd": "",
                "filename": "",
                "filepath": "",
                "nametype": "",
                "comm": "",
            }

        event = AUDIT_BUFFER[event_id]
        if not event["date"]:
            event["date"] = date
        if not event["pc"]:
            event["pc"] = pc

        if message.startswith("type=SYSCALL"):
            username = _extract_username(message)
            auid = _extract_auid(message)
            comm = _extract_comm(message)
            if username:
                event["user"] = username
            elif auid and not event["user"]:
                event["user"] = auid
            if comm:
                event["comm"] = comm
        elif message.startswith("type=CWD"):
            cwd = _extract_cwd(message)
            if cwd:
                event["cwd"] = cwd
        elif message.startswith("type=PATH"):
            item_idx = _extract_item_index(message)
            path_name = _extract_path_name(message)
            nametype = _extract_nametype(message)
            if item_idx == 1 and path_name:
                event["filename"] = path_name.split("/")[-1]
                event["filepath"] = event.get("cwd", "")
                event["nametype"] = nametype
            elif item_idx == 0 and path_name and nametype != "PARENT" and not event.get("filename"):
                event["filename"] = path_name.split("/")[-1]
                event["filepath"] = event.get("cwd", "")
                event["nametype"] = nametype

        if not _should_flush(event):
            return {"parse_status": "buffered", "event_id": event_id}

        activity = _infer_activity(event.get("comm", ""), event.get("nametype", ""))
        row = {
            "id": str(uuid.uuid4()),
            "date": event.get("date", ""),
            "user": event.get("user", ""),
            "pc": event.get("pc", ""),
            "filepath": event.get("filepath", ""),
            "filename": event.get("filename", ""),
            "activity": activity,
        }

        append_row(FILE_CSV, FILE_FIELDS, row)
        print(f"[file] parsed row -> {row}")
        AUDIT_BUFFER.pop(event_id, None)
        return {"parse_status": "ok", "row": row, "csv_type": "file"}
    except Exception as exc:
        print(f"[file] exception: {exc}")
        print(traceback.format_exc())
        return {"parse_status": "failed", "reason": str(exc), "csv_type": "file"}
