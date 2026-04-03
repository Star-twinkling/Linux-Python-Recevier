import csv
import os
import traceback

from config import debug_log


def append_row(csv_path: str, fieldnames: list, row: dict):
    abs_path = os.path.abspath(csv_path)
    parent = os.path.dirname(abs_path)
    if parent:
        os.makedirs(parent, exist_ok=True)

        
    file_exists = os.path.exists(abs_path)
    debug_log("csv", f"append_row path={abs_path}")

    try:
        with open(abs_path, "a", newline="", encoding="utf-8-sig") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)

            if not file_exists:
                writer.writeheader()

            clean_row = {k: row.get(k, "") for k in fieldnames}
            writer.writerow(clean_row)
    except Exception as exc:
        print(f"[csv] failed to append row path={abs_path} error={exc}")
        print(traceback.format_exc())
        raise


def append_csv_row(csv_path: str, fieldnames: list, row: dict):
    append_row(csv_path, fieldnames, row)
