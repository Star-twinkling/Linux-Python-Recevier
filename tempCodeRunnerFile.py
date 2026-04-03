from flask import Flask, request, jsonify
import socket
from datetime import datetime

app = Flask(__name__)

# 获取本机 IP 用于显示
def get_host_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(('8.8.8.8', 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except:
        return "127.0.0.1"

def save_log_to_file(log_data):
    """将日志保存到 data.txt 文件"""
    log_route ="D:/example/python-vs/python_reciver/data.txt"
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with open(log_route, "a", encoding="utf-8") as f:
        f.write(f"[{timestamp}] {str(log_data)}\n")

@app.route("/log", methods=["POST","GET"])
def receive_log():
    try:
        data = request.get_json()
        client_ip = request.remote_addr
        
        print(f"[INFO] Received logs from {client_ip}")
        
        if isinstance(data, dict):
            logs = [data]
        elif isinstance(data, list):
            logs = data
        else:
            # 保存错误信息到文件
            error_msg = {"error": "Invalid data format", "client_ip": client_ip, "received_data": str(data)}
            save_log_to_file(error_msg)
            return jsonify({"status": "error", "message": "Invalid data"}), 400
        
        for log in logs:
            log_type = log.get("log_type", "unknown")
            # 将字符限制从80增加到500，以便显示完整的email内容
            message = log.get("message", "no message")
            truncated_message = str(message)[:500]  # 增加到500个字符
            if len(str(message)) > 500:
                truncated_message += "...(内容截断)"
            
            print(f"   [{log_type}] {truncated_message}")
            
            # 保存原始日志到文件（不截断）
            save_log_to_file(log)
        
        return jsonify({
            "status": "ok", 
            "received": len(logs),
            "server_ip": get_host_ip(),
            "time": datetime.now().isoformat()
        }), 200
        
    except Exception as e:
        print(f"[ERROR] {e}")
        # 保存错误信息到文件
        error_info = {
            "timestamp": datetime.now().isoformat(),
            "error": str(e),
            "client_ip": request.remote_addr if hasattr(request, 'remote_addr') else "unknown"
        }
        save_log_to_file(error_info)
        return jsonify({"status": "error", "message": str(e)}), 500

if __name__ == "__main__":
    host_ip = get_host_ip()
    print("="*70)
    print("[INFO] Windows log receiver started")
    print(f"[INFO] Listening on: http://{host_ip}:5000")
    print("[INFO] Local address: http://127.0.0.1:5000")
    print("[INFO] All interfaces: http://0.0.0.0:5000")
    print("="*70)
    print("[INFO] Raw logs will be saved to: data.txt")
    print("[INFO] Raw log file path: current directory")
    print("="*70)
    print("[INFO] Waiting for Logstash forwarded logs...")
    print("-"*70)
    
    # 🎯 关键：确保绑定到所有接口
    app.run(host="0.0.0.0", port=5000, debug=False)
