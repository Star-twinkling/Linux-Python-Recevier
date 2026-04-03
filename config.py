import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEBUG = os.getenv("RECEIVER_DEBUG", "").strip().lower() in {"1", "true", "yes", "on"}

DATA_DIR = os.path.join(BASE_DIR, "data")
RAW_DIR = os.path.join(DATA_DIR, "raw")
STRUCTURED_DIR = os.path.join(DATA_DIR, "structured")
ANALYSIS_DIR = os.path.join(DATA_DIR, "analysis")

RAW_LOG_FILE = os.path.join(RAW_DIR, "data.txt")
FAILED_TO_PARSE_JSONL = os.path.join(RAW_DIR, "failed_to_parse.jsonl")

LOGON_CSV = os.path.join(STRUCTURED_DIR, "logon.csv")
FILE_CSV = os.path.join(STRUCTURED_DIR, "file.csv")
HTTP_CSV = os.path.join(STRUCTURED_DIR, "http.csv")
EMAIL_CSV = os.path.join(STRUCTURED_DIR, "email.csv")

DRAIN_CLUSTERS_JSONL = os.path.join(ANALYSIS_DIR, "drain_clusters.jsonl")
DRAIN_CLUSTER_STATS_CSV = os.path.join(ANALYSIS_DIR, "drain_cluster_stats.csv")
DRAIN3_SNAPSHOT_FILE = os.path.join(ANALYSIS_DIR, "drain3_state.bin")

DRAIN_BACKEND = os.getenv("DRAIN_BACKEND", "drain3").strip().lower() or "drain3"
DRAIN3_SIM_TH = float(os.getenv("DRAIN3_SIM_TH", "0.4"))
DRAIN3_DEPTH = int(os.getenv("DRAIN3_DEPTH", "4"))
DRAIN3_MAX_CHILDREN = int(os.getenv("DRAIN3_MAX_CHILDREN", "100"))
DRAIN3_MAX_CLUSTERS = int(os.getenv("DRAIN3_MAX_CLUSTERS", "1024"))
DRAIN3_SNAPSHOT_INTERVAL_MINUTES = int(os.getenv("DRAIN3_SNAPSHOT_INTERVAL_MINUTES", "1"))

KNOWN_LOG_TYPES = {"logon", "file", "http", "email", "mail"}

for directory in (RAW_DIR, STRUCTURED_DIR, ANALYSIS_DIR):
    os.makedirs(directory, exist_ok=True)


def debug_log(scope: str, message: str) -> None:
    if DEBUG:
        print(f"[DEBUG][{scope}] {message}")


def print_runtime_paths() -> None:
    print(f"[config] BASE_DIR={os.path.abspath(BASE_DIR)}")
    print(f"[config] RAW_LOG_FILE={os.path.abspath(RAW_LOG_FILE)}")
    print(f"[config] FAILED_TO_PARSE_JSONL={os.path.abspath(FAILED_TO_PARSE_JSONL)}")
    print(f"[config] HTTP_CSV={os.path.abspath(HTTP_CSV)}")
    print(f"[config] LOGON_CSV={os.path.abspath(LOGON_CSV)}")
    print(f"[config] DRAIN_CLUSTERS_JSONL={os.path.abspath(DRAIN_CLUSTERS_JSONL)}")
    print(f"[config] DRAIN_CLUSTER_STATS_CSV={os.path.abspath(DRAIN_CLUSTER_STATS_CSV)}")
    print(f"[config] DRAIN_BACKEND={DRAIN_BACKEND}")
    print(f"[config] DRAIN3_SNAPSHOT_FILE={os.path.abspath(DRAIN3_SNAPSHOT_FILE)}")


debug_log("config", f"BASE_DIR={BASE_DIR}")
debug_log("config", f"RAW_LOG_FILE={RAW_LOG_FILE}")
debug_log("config", f"FAILED_TO_PARSE_JSONL={FAILED_TO_PARSE_JSONL}")
debug_log("config", f"LOGON_CSV={LOGON_CSV}")
debug_log("config", f"HTTP_CSV={HTTP_CSV}")
debug_log("config", f"DRAIN_CLUSTERS_JSONL={DRAIN_CLUSTERS_JSONL}")
debug_log("config", f"DRAIN_BACKEND={DRAIN_BACKEND}")
debug_log("config", f"DRAIN3_SNAPSHOT_FILE={DRAIN3_SNAPSHOT_FILE}")
