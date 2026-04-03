from __future__ import annotations

from typing import Any


def parse_log(raw_log: dict[str, Any]) -> dict[str, Any]:
    return {
        "csv_type": "unknown",
        "row": None,
        "parse_status": "unknown_type",
        "error": "unsupported log_type",
    }
