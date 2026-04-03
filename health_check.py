from __future__ import annotations

import importlib
import os
import tempfile
import traceback
from pathlib import Path
from typing import Callable

CHECK_RESULTS: list[tuple[str, str, str]] = []


def record(status: str, name: str, detail: str = "") -> None:
    CHECK_RESULTS.append((status, name, detail))
    suffix = f" - {detail}" if detail else ""
    print(f"[{status}] {name}{suffix}")


def run_check(name: str, func: Callable[[], None]) -> None:
    try:
        func()
        record("OK", name)
    except FileNotFoundError as exc:
        record("WARN", name, str(exc))
    except Exception as exc:
        record("FAIL", name, str(exc))
        print(traceback.format_exc())


def check_import(module_name: str) -> None:
    importlib.import_module(module_name)


def check_directory(path: str) -> None:
    file_path = Path(path)
    if not file_path.exists():
        raise FileNotFoundError(f"directory not found: {file_path}")
    if not file_path.is_dir():
        raise RuntimeError(f"not a directory: {file_path}")


def check_writable_directory(path: str) -> None:
    file_path = Path(path)
    file_path.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=file_path, delete=False) as temp_file:
        temp_file.write("health-check")
        temp_name = temp_file.name
    Path(temp_name).unlink(missing_ok=True)


def check_optional_file(path: str) -> None:
    file_path = Path(path)
    if not file_path.exists():
        raise FileNotFoundError(f"optional file not found: {file_path}")
    if file_path.is_file() and file_path.stat().st_size == 0:
        record("WARN", f"file content check: {file_path.name}", "file exists but is empty")


def main() -> int:
    from config import (
        ANALYSIS_DIR,
        DATA_DIR,
        DRAIN_CLUSTER_STATS_CSV,
        DRAIN_CLUSTERS_JSONL,
        EMAIL_CSV,
        FAILED_TO_PARSE_JSONL,
        FILE_CSV,
        HTTP_CSV,
        LOGON_CSV,
        RAW_DIR,
        RAW_LOG_FILE,
        STRUCTURED_DIR,
    )

    modules = [
        "config",
        "receiver",
        "dispatcher",
        "analysis.drain_manager",
        "parsers.logon",
        "parsers.file",
        "parsers.http",
        "parsers.email",
        "parsers.unknown",
        "utils.csv_utils",
        "app",
    ]
    for module_name in modules:
        run_check(f"import {module_name}", lambda module_name=module_name: check_import(module_name))

    for label, directory in [
        ("data dir", DATA_DIR),
        ("raw dir", RAW_DIR),
        ("structured dir", STRUCTURED_DIR),
        ("analysis dir", ANALYSIS_DIR),
    ]:
        run_check(label, lambda directory=directory: check_directory(directory))
        run_check(f"writable {label}", lambda directory=directory: check_writable_directory(directory))

    for file_path in [
        RAW_LOG_FILE,
        LOGON_CSV,
        FILE_CSV,
        HTTP_CSV,
        EMAIL_CSV,
        FAILED_TO_PARSE_JSONL,
        DRAIN_CLUSTERS_JSONL,
        DRAIN_CLUSTER_STATS_CSV,
    ]:
        run_check(f"optional file {Path(file_path).name}", lambda file_path=file_path: check_optional_file(file_path))

    def app_snapshot_check() -> None:
        import app

        snapshot = app.get_runtime_snapshot()
        required_keys = {"raw_logs", "structured", "failed_logs", "cluster_stats", "metrics"}
        missing = required_keys.difference(snapshot.keys())
        if missing:
            raise RuntimeError(f"snapshot missing keys: {sorted(missing)}")

    run_check("streamlit snapshot build", app_snapshot_check)

    ok_count = sum(1 for status, _, _ in CHECK_RESULTS if status == "OK")
    warn_count = sum(1 for status, _, _ in CHECK_RESULTS if status == "WARN")
    fail_count = sum(1 for status, _, _ in CHECK_RESULTS if status == "FAIL")
    print("-" * 60)
    print(f"Summary: OK={ok_count} WARN={warn_count} FAIL={fail_count}")
    return 1 if fail_count else 0


if __name__ == "__main__":
    raise SystemExit(main())
