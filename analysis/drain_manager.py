from __future__ import annotations

import csv
import json
import os
import re
import traceback
from dataclasses import dataclass, field
from datetime import datetime
from threading import Lock
from typing import Any

from config import (
    DRAIN3_DEPTH,
    DRAIN3_MAX_CHILDREN,
    DRAIN3_MAX_CLUSTERS,
    DRAIN3_SIM_TH,
    DRAIN3_SNAPSHOT_FILE,
    DRAIN3_SNAPSHOT_INTERVAL_MINUTES,
    DRAIN_BACKEND,
    DRAIN_CLUSTERS_JSONL,
    DRAIN_CLUSTER_STATS_CSV,
    FAILED_TO_PARSE_JSONL,
)

try:
    from drain3.file_persistence import FilePersistence
    from drain3.template_miner import TemplateMiner
    from drain3.template_miner_config import TemplateMinerConfig

    DRAIN3_AVAILABLE = True
except ImportError:
    FilePersistence = None
    TemplateMiner = None
    TemplateMinerConfig = None
    DRAIN3_AVAILABLE = False


URL_PATTERN = re.compile(r"\b(?:https?|ftp)://[^\s]+", re.IGNORECASE)
IP_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
UUID_PATTERN = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-5][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}\b"
)
HEX_PATTERN = re.compile(r"\b(?:0x)?[0-9a-fA-F]{12,}\b")
TIMESTAMP_PATTERN = re.compile(
    r"\b\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?\b"
)
DATE_TIME_TEXT_PATTERN = re.compile(
    r"\b[A-Z][a-z]{2}\s+[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\d{4}\b"
)
WINDOWS_PATH_PATTERN = re.compile(r"\b[A-Za-z]:\\(?:[^\\\s]+\\)*[^\\\s]*")
LINUX_PATH_PATTERN = re.compile(r"(?<!\w)/(?:[^\s/]+/)*[^\s/]+")
DOMAIN_PATTERN = re.compile(r"\b(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}\b")
PC_PATTERN = re.compile(r"\b(?:pc|host|srv|client|workstation)[-_][A-Za-z0-9._-]*\b", re.IGNORECASE)
NUMBER_PATTERN = re.compile(r"\b\d+\b")
KEY_VALUE_PATTERN = re.compile(r"\b(?P<key>[A-Za-z_][A-Za-z0-9_.-]*)=(?P<value>[^\s]+)")
WHITESPACE_PATTERN = re.compile(r"\s+")

USER_KEYS = {"user", "linux_user", "username", "account", "subjectuser", "actor", "login"}
PC_KEYS = {"pc", "computer", "workstation", "client_pc", "device"}
HOST_KEYS = {"host", "hostname", "target", "server", "dest", "dst", "domain"}
IP_KEYS = {"src", "src_ip", "dst_ip", "client_ip", "remote_ip", "ip", "addr"}
STATUS_KEYS = {"status", "result", "outcome"}
NUM_KEYS = {"code", "ref", "retry", "pid", "uid", "gid", "port", "count"}

CLUSTER_STATS_FIELDS = [
    "cluster_id",
    "template",
    "log_count",
    "first_seen",
    "last_seen",
    "latest_log",
    "source",
    "log_type",
]
MAX_EXAMPLES = 5
MATCH_THRESHOLD = 0.5


def _utc_now() -> str:
    return datetime.utcnow().replace(microsecond=0).isoformat() + "Z"


def _ensure_parent_dir(path: str) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)


def _append_jsonl(path: str, item: dict[str, Any]) -> None:
    _ensure_parent_dir(path)
    with open(path, "a", encoding="utf-8") as file_obj:
        file_obj.write(json.dumps(item, ensure_ascii=False) + "\n")


def _write_stats_csv(path: str, rows: list[dict[str, Any]]) -> None:
    _ensure_parent_dir(path)
    with open(path, "w", newline="", encoding="utf-8-sig") as file_obj:
        writer = csv.DictWriter(file_obj, fieldnames=CLUSTER_STATS_FIELDS)
        writer.writeheader()
        for row in rows:
            writer.writerow({field: row.get(field, "") for field in CLUSTER_STATS_FIELDS})


def _strip_wrapper(value: str) -> str:
    return value.strip().strip('"\'()[]{}<>,;')


def _looks_like_pc(value: str) -> bool:
    return bool(PC_PATTERN.fullmatch(_strip_wrapper(value)))


def _looks_like_url(value: str) -> bool:
    return bool(URL_PATTERN.fullmatch(_strip_wrapper(value)))


def _looks_like_path(value: str) -> bool:
    clean = _strip_wrapper(value)
    return bool(WINDOWS_PATH_PATTERN.fullmatch(clean) or LINUX_PATH_PATTERN.fullmatch(clean))


def _normalize_scalar(value: str) -> str:
    clean = _strip_wrapper(value)
    if not clean:
        return value
    if _looks_like_url(clean):
        return "<URL>"
    if IP_PATTERN.fullmatch(clean):
        return "<IP>"
    if UUID_PATTERN.fullmatch(clean):
        return "<UUID>"
    if HEX_PATTERN.fullmatch(clean):
        return "<HEX>"
    if TIMESTAMP_PATTERN.fullmatch(clean) or DATE_TIME_TEXT_PATTERN.fullmatch(clean):
        return "<TS>"
    if _looks_like_path(clean):
        return "<PATH>"
    if _looks_like_pc(clean):
        return "<PC>"
    if clean.isdigit():
        return "<NUM>"
    return value


def _normalize_key_values(text: str) -> str:
    def replacer(match: re.Match[str]) -> str:
        key = match.group("key")
        value = match.group("value")
        lower_key = key.lower()
        placeholder: str | None = None

        if lower_key in USER_KEYS:
            placeholder = "<USER>"
        elif lower_key in PC_KEYS:
            placeholder = "<PC>"
        elif lower_key in IP_KEYS:
            placeholder = "<IP>"
        elif lower_key in HOST_KEYS:
            scalar = _normalize_scalar(value)
            if scalar in {"<URL>", "<IP>", "<PATH>", "<PC>"}:
                placeholder = scalar
            else:
                placeholder = "<HOST>"
        elif lower_key in STATUS_KEYS:
            placeholder = "<STATUS>"
        elif lower_key in NUM_KEYS:
            placeholder = "<NUM>"
        else:
            scalar = _normalize_scalar(value)
            if scalar != value:
                placeholder = scalar

        if placeholder is None:
            return match.group(0)
        return f"{key}={placeholder}"

    return KEY_VALUE_PATTERN.sub(replacer, text)


def _fold_free_text(text: str, log_type: str | None = None) -> str:
    tokens = text.split()
    if len(tokens) < 3:
        return text

    first = tokens[0]
    structured_positions = [
        index for index, token in enumerate(tokens[1:], start=1) if "=" in token or token.startswith("<")
    ]
    if not structured_positions:
        return text

    first_structured = structured_positions[0]
    middle = tokens[1:first_structured]
    suffix = tokens[first_structured:]

    looks_like_event = first.isupper() or first.endswith(":") or log_type in {"http", "unknown"}
    if looks_like_event and len(middle) >= 1:
        return " ".join([first, "<FREE_TEXT>", *suffix])
    return text


def normalize_message(message: str, log_type: str | None = None) -> str:
    text = str(message or "").strip()
    if not text:
        return ""

    text = _normalize_key_values(text)
    text = URL_PATTERN.sub("<URL>", text)
    text = UUID_PATTERN.sub("<UUID>", text)
    text = IP_PATTERN.sub("<IP>", text)
    text = TIMESTAMP_PATTERN.sub("<TS>", text)
    text = DATE_TIME_TEXT_PATTERN.sub("<TS>", text)
    text = WINDOWS_PATH_PATTERN.sub("<PATH>", text)
    text = LINUX_PATH_PATTERN.sub("<PATH>", text)
    text = HEX_PATTERN.sub("<HEX>", text)
    text = PC_PATTERN.sub("<PC>", text)

    if log_type == "http":
        text = DOMAIN_PATTERN.sub("<HOST>", text)

    text = NUMBER_PATTERN.sub("<NUM>", text)
    text = WHITESPACE_PATTERN.sub(" ", text).strip()
    text = _fold_free_text(text, log_type)
    return text


def extract_message(raw_log: Any) -> str:
    if isinstance(raw_log, dict):
        event = raw_log.get("event")
        candidates = [
            raw_log.get("message"),
            raw_log.get("msg"),
            raw_log.get("log"),
            event.get("original") if isinstance(event, dict) else None,
        ]
        for candidate in candidates:
            if candidate is not None and str(candidate).strip():
                return str(candidate).strip()
    return str(raw_log or "").strip()


@dataclass
class ClusterMeta:
    cluster_id: str
    template: str
    log_count: int
    first_seen: str
    last_seen: str
    latest_log: str
    source: str
    log_type: str
    examples: list[str] = field(default_factory=list)

    def to_stats_row(self) -> dict[str, Any]:
        return {
            "cluster_id": self.cluster_id,
            "template": self.template,
            "log_count": self.log_count,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "latest_log": self.latest_log,
            "source": self.source,
            "log_type": self.log_type,
        }


@dataclass
class BackendResult:
    cluster_id: str
    template: str
    size: int
    is_new_cluster: bool
    backend: str
    change_type: str


class SimpleBackend:
    backend_name = "simple"

    def __init__(self) -> None:
        self._clusters: dict[str, list[str]] = {}
        self._sizes: dict[str, int] = {}
        self._next_cluster_number = 1

    def _score_cluster(self, tokens: list[str], template_tokens: list[str]) -> float:
        if len(tokens) != len(template_tokens):
            return 0.0
        matched = 0
        for token, template_token in zip(tokens, template_tokens):
            if template_token == "<*>" or token == template_token:
                matched += 1
        return matched / max(len(tokens), 1)

    def _merge_template(self, template_tokens: list[str], tokens: list[str]) -> list[str]:
        return [left if left == right else "<*>" for left, right in zip(template_tokens, tokens)]

    def add_message(self, normalized_message: str) -> BackendResult:
        tokens = normalized_message.split() or [normalized_message]
        best_cluster_id = ""
        best_score = 0.0

        for cluster_id, template_tokens in self._clusters.items():
            score = self._score_cluster(tokens, template_tokens)
            if score > best_score:
                best_score = score
                best_cluster_id = cluster_id

        if best_cluster_id and best_score >= MATCH_THRESHOLD:
            merged = self._merge_template(self._clusters[best_cluster_id], tokens)
            self._clusters[best_cluster_id] = merged
            self._sizes[best_cluster_id] += 1
            template = " ".join(merged)
            print(f"[drain] simple matched cluster_id={best_cluster_id} score={best_score:.3f}")
            print(f"[drain] merged into cluster cluster_id={best_cluster_id} template={template}")
            return BackendResult(
                cluster_id=best_cluster_id,
                template=template,
                size=self._sizes[best_cluster_id],
                is_new_cluster=False,
                backend=self.backend_name,
                change_type="cluster_matched",
            )

        cluster_id = f"C{self._next_cluster_number}"
        self._next_cluster_number += 1
        self._clusters[cluster_id] = tokens
        self._sizes[cluster_id] = 1
        template = " ".join(tokens)
        print(f"[drain] simple matched cluster_id={cluster_id} score=0.000")
        print(f"[drain] created new cluster cluster_id={cluster_id} template={template}")
        return BackendResult(
            cluster_id=cluster_id,
            template=template,
            size=1,
            is_new_cluster=True,
            backend=self.backend_name,
            change_type="cluster_created",
        )

    def flush(self) -> None:
        return None


class Drain3Backend:
    backend_name = "drain3"

    def __init__(self) -> None:
        if not DRAIN3_AVAILABLE or TemplateMiner is None or TemplateMinerConfig is None or FilePersistence is None:
            raise RuntimeError("drain3 package is not available")

        _ensure_parent_dir(DRAIN3_SNAPSHOT_FILE)
        config = TemplateMinerConfig()
        config.profiling_enabled = False
        config.snapshot_interval_minutes = DRAIN3_SNAPSHOT_INTERVAL_MINUTES
        config.drain_sim_th = DRAIN3_SIM_TH
        config.drain_depth = DRAIN3_DEPTH
        config.drain_max_children = DRAIN3_MAX_CHILDREN
        config.drain_max_clusters = DRAIN3_MAX_CLUSTERS
        config.parametrize_numeric_tokens = False
        self._miner = TemplateMiner(persistence_handler=FilePersistence(DRAIN3_SNAPSHOT_FILE), config=config)
        print(f"[drain] Drain3 initialized snapshot={DRAIN3_SNAPSHOT_FILE}")

    def add_message(self, normalized_message: str) -> BackendResult:
        result = self._miner.add_log_message(normalized_message)
        raw_cluster_id = result.get("cluster_id")
        cluster_id = f"C{raw_cluster_id}"
        cluster = self._miner.drain.id_to_cluster.get(raw_cluster_id)
        template = str(result.get("template_mined") or "").strip()
        if not template and cluster is not None:
            template = cluster.get_template()
        if not template:
            template = normalized_message

        size = int(result.get("cluster_size") or (cluster.size if cluster is not None else 1) or 1)
        change_type = str(result.get("change_type") or "none")
        print(
            f"[drain] drain3 matched cluster_id={cluster_id} change_type={change_type} size={size} template={template}"
        )
        if change_type == "cluster_created":
            print(f"[drain] created new cluster cluster_id={cluster_id}")
        else:
            print(f"[drain] merged into cluster cluster_id={cluster_id}")

        return BackendResult(
            cluster_id=cluster_id,
            template=template,
            size=size,
            is_new_cluster=change_type == "cluster_created",
            backend=self.backend_name,
            change_type=change_type,
        )

    def flush(self) -> None:
        self._miner.save_state("manual_flush")


class DrainManager:
    def __init__(self) -> None:
        self._lock = Lock()
        self._cluster_meta: dict[str, ClusterMeta] = {}
        self._backend = self._build_backend()
        self.backend_name = self._backend.backend_name
        if self._should_load_existing_meta():
            self._load_existing_cluster_meta()

    def _build_backend(self) -> Drain3Backend | SimpleBackend:
        requested = DRAIN_BACKEND
        if requested == "drain3":
            try:
                return Drain3Backend()
            except Exception as exc:
                print(f"[drain] failed to initialize drain3 backend: {exc}")
                print(traceback.format_exc())
                print("[drain] falling back to simple backend")
                return SimpleBackend()
        return SimpleBackend()

    def _should_load_existing_meta(self) -> bool:
        if self.backend_name == "drain3" and not os.path.exists(DRAIN3_SNAPSHOT_FILE):
            print("[drain] no Drain3 snapshot found, starting fresh cluster state")
            return False
        return os.path.exists(DRAIN_CLUSTER_STATS_CSV)

    def _load_existing_cluster_meta(self) -> None:
        try:
            with open(DRAIN_CLUSTER_STATS_CSV, "r", encoding="utf-8-sig", newline="") as file_obj:
                reader = csv.DictReader(file_obj)
                for row in reader:
                    cluster_id = str(row.get("cluster_id") or "").strip()
                    template = str(row.get("template") or "").strip()
                    if not cluster_id or not template:
                        continue
                    self._cluster_meta[cluster_id] = ClusterMeta(
                        cluster_id=cluster_id,
                        template=template,
                        log_count=int(row.get("log_count") or 0),
                        first_seen=str(row.get("first_seen") or "").strip(),
                        last_seen=str(row.get("last_seen") or "").strip(),
                        latest_log=str(row.get("latest_log") or "").strip(),
                        source=str(row.get("source") or "").strip(),
                        log_type=str(row.get("log_type") or "").strip(),
                    )
        except Exception as exc:
            print(f"[drain] failed to load existing cluster meta: {exc}")
            print(traceback.format_exc())

    def save_failed_log(
        self,
        message: str,
        raw_log: dict[str, Any] | Any,
        source: str,
        log_type: str,
        reason: str,
    ) -> None:
        entry = {
            "time": _utc_now(),
            "source": source,
            "log_type": log_type,
            "reason": reason,
            "message": str(message or ""),
            "raw_log": raw_log,
        }
        try:
            _append_jsonl(FAILED_TO_PARSE_JSONL, entry)
        except Exception as exc:
            print(f"[drain] failed to save failed log: {exc}")
            print(traceback.format_exc())

    def add_log(
        self,
        message: str,
        raw_log: dict[str, Any] | Any,
        source: str,
        log_type: str,
        reason: str | None = None,
    ) -> dict[str, Any]:
        raw_message = str(message or extract_message(raw_log) or "")
        normalized_message = normalize_message(raw_message, log_type=log_type)
        print(f"[drain] raw={raw_message}")
        print(f"[drain] normalized={normalized_message}")
        print(f"[drain] add_log source={source}, log_type={log_type}, backend={self.backend_name}")

        if not normalized_message:
            normalized_message = "<EMPTY>"

        with self._lock:
            backend_result = self._backend.add_message(normalized_message)
            now = _utc_now()
            cluster_meta = self._cluster_meta.get(backend_result.cluster_id)
            examples = [] if cluster_meta is None else list(cluster_meta.examples)
            examples = (examples + [normalized_message])[-MAX_EXAMPLES:]

            if cluster_meta is None:
                first_seen = now
                previous_count = 0
            else:
                first_seen = cluster_meta.first_seen
                previous_count = cluster_meta.log_count

            self._cluster_meta[backend_result.cluster_id] = ClusterMeta(
                cluster_id=backend_result.cluster_id,
                template=backend_result.template,
                log_count=max(backend_result.size, previous_count + 1 if not backend_result.is_new_cluster else 1),
                first_seen=first_seen,
                last_seen=now,
                latest_log=normalized_message,
                source=source,
                log_type=log_type,
                examples=examples,
            )
            meta = self._cluster_meta[backend_result.cluster_id]

            event = {
                "time": now,
                "cluster_id": meta.cluster_id,
                "template": meta.template,
                "log_count": meta.log_count,
                "source": source,
                "log_type": log_type,
                "reason": reason,
                "backend": self.backend_name,
                "first_seen": meta.first_seen,
                "last_seen": meta.last_seen,
                "latest_log": meta.latest_log,
                "examples": meta.examples,
                "is_new_cluster": backend_result.is_new_cluster,
                "raw_message": raw_message,
            }
            try:
                _append_jsonl(DRAIN_CLUSTERS_JSONL, event)
                self.flush_clusters()
            except Exception as exc:
                print(f"[drain] failed to persist cluster info: {exc}")
                print(traceback.format_exc())

        return {
            "cluster_id": meta.cluster_id,
            "template": meta.template,
            "size": meta.log_count,
            "is_new_cluster": backend_result.is_new_cluster,
            "source": source,
            "log_type": log_type,
        }

    def flush_clusters(self) -> None:
        try:
            self._backend.flush()
        except Exception as exc:
            print(f"[drain] backend flush failed: {exc}")
            print(traceback.format_exc())

        rows = [meta.to_stats_row() for meta in self._cluster_meta.values()]
        rows.sort(key=lambda item: int(str(item["cluster_id"]).lstrip("C")) if str(item["cluster_id"]).lstrip("C").isdigit() else 0)
        _write_stats_csv(DRAIN_CLUSTER_STATS_CSV, rows)
        print("[drain] cluster stats saved")

    def get_cluster_summary(self) -> list[dict[str, Any]]:
        return [
            meta.to_stats_row()
            for meta in sorted(
                self._cluster_meta.values(),
                key=lambda item: int(item.cluster_id.lstrip("C")) if item.cluster_id.lstrip("C").isdigit() else 0,
            )
        ]


_MANAGER = DrainManager()


def get_drain_manager() -> DrainManager:
    return _MANAGER
