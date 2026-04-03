from __future__ import annotations

import os
import socket
import traceback
from datetime import datetime

from flask import Flask, jsonify, request

from config import RAW_LOG_FILE, print_runtime_paths
from dispatcher import dispatch_log

app = Flask(__name__)


def get_host_ip():
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.connect(("8.8.8.8", 80))
        ip = sock.getsockname()[0]
        sock.close()
        return ip
    except Exception as exc:
        print(f"[receiver] failed to resolve host ip: {exc}")
        print(traceback.format_exc())
        return "127.0.0.1"


def save_log_to_file(log_data):
    """Keep original raw log persistence unchanged and always append."""
    os.makedirs(os.path.dirname(RAW_LOG_FILE), exist_ok=True)
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with open(RAW_LOG_FILE, "a", encoding="utf-8") as file_obj:
        file_obj.write(f"[{timestamp}] {str(log_data)}\n")


@app.route("/log", methods=["POST", "GET"])
def receive_log():
    try:
        data = request.get_json(silent=True)
        client_ip = request.remote_addr
        print(f"[receiver] log received client_ip={client_ip}")

        if isinstance(data, dict):
            logs = [data]
        elif isinstance(data, list):
            logs = data
        else:
            error_msg = {
                "error": "Invalid data format",
                "client_ip": client_ip,
                "received_data": str(data),
            }
            save_log_to_file(error_msg)
            print("[receiver] invalid request payload, saved to raw log")
            return jsonify({"status": "error", "message": "Invalid data"}), 400

        results = []
        for index, log in enumerate(logs, start=1):
            try:
                print(f"[receiver] processing index={index}")
                save_log_to_file(log)
                print("[receiver] raw log saved")
            except Exception as exc:
                print(f"[receiver] failed to save raw log: {exc}")
                print(traceback.format_exc())

            try:
                print("[receiver] dispatch start")
                result = dispatch_log(log)
                print(f"[receiver] dispatch result={result}")
                results.append(result)
            except Exception as parse_err:
                print(f"[receiver] dispatch exception: {parse_err}")
                print(traceback.format_exc())
                error_info = {
                    "timestamp": datetime.now().isoformat(),
                    "error": str(parse_err),
                    "stage": "dispatch_log",
                    "raw_log": log,
                }
                try:
                    save_log_to_file(error_info)
                except Exception as save_exc:
                    print(f"[receiver] failed to save dispatch error info: {save_exc}")
                    print(traceback.format_exc())

        return jsonify(
            {
                "status": "ok",
                "received": len(logs),
                "results": results,
                "server_ip": get_host_ip(),
                "time": datetime.now().isoformat(),
            }
        ), 200
    except Exception as exc:
        print(f"[receiver] fatal exception: {exc}")
        print(traceback.format_exc())
        error_info = {
            "timestamp": datetime.now().isoformat(),
            "error": str(exc),
            "client_ip": request.remote_addr if hasattr(request, "remote_addr") else "unknown",
        }
        try:
            save_log_to_file(error_info)
        except Exception as save_exc:
            print(f"[receiver] failed to save fatal error info: {save_exc}")
            print(traceback.format_exc())
        return jsonify({"status": "error", "message": str(exc)}), 500


if __name__ == "__main__":
    host_ip = get_host_ip()
    print("=" * 70)
    print("[INFO] Windows log receiver started")
    print(f"[INFO] Listening on: http://{host_ip}:5000")
    print("[INFO] Local address: http://127.0.0.1:5000")
    print("[INFO] All interfaces: http://0.0.0.0:5000")
    print("=" * 70)
    print_runtime_paths()
    print("=" * 70)
    print("[INFO] Waiting for Logstash forwarded logs...")
    print("-" * 70)
    app.run(host="0.0.0.0", port=5000, debug=False)
