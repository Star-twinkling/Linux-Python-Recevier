from __future__ import annotations

import ast
import json
import re
from datetime import date, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import altair as alt
import pandas as pd
import streamlit as st

from config import (
    ANALYSIS_DIR,
    BASE_DIR,
    DATA_DIR,
    DRAIN_BACKEND,
    DRAIN_CLUSTERS_JSONL,
    DRAIN_CLUSTER_STATS_CSV,
    DRAIN3_SNAPSHOT_FILE,
    EMAIL_CSV,
    FAILED_TO_PARSE_JSONL,
    FILE_CSV,
    HTTP_CSV,
    KNOWN_LOG_TYPES,
    LOGON_CSV,
    RAW_LOG_FILE,
    STRUCTURED_DIR,
)

APP_TITLE = "多源日志预处理与结构化分析系统"
APP_SUBTITLE = "实现 Logon、File、Email、HTTP 四类日志的接收、解析、失败兜底与结构化输出。"
PAGE_OPTIONS = [
    "系统总览",
    "原始日志接收",
    "结构化结果展示",
    "解析失败与 Drain 聚类",
    "日志类型明细",
    "运行状态与配置",
]
LOG_TYPE_ORDER = ["logon", "file", "email", "http", "unknown"]
RAW_USER_PATTERN = re.compile(r"(?:^|\s)(?:linux_user|user|username)=([^\s]+)", re.IGNORECASE)
DATA_FILE_MAP = {
    "raw": ("原始日志文件", RAW_LOG_FILE),
    "logon": ("logon.csv", LOGON_CSV),
    "file": ("file.csv", FILE_CSV),
    "http": ("http.csv", HTTP_CSV),
    "email": ("email.csv", EMAIL_CSV),
    "failed": ("failed_to_parse.jsonl", FAILED_TO_PARSE_JSONL),
    "drain_clusters": ("drain_clusters.jsonl", DRAIN_CLUSTERS_JSONL),
    "drain_stats": ("drain_cluster_stats.csv", DRAIN_CLUSTER_STATS_CSV),
}

st.set_page_config(
    page_title=APP_TITLE,
    page_icon="📊",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(
    """
    <style>
    .block-container {padding-top: 2rem; padding-bottom: 2rem;}
    .stMetric {background-color: #f7f9fc; border: 1px solid #e8edf3; border-radius: 12px; padding: 0.6rem;}
    .stMetric label {font-size: 0.88rem !important;}
    .stMetric [data-testid="stMetricValue"] {font-size: 1.2rem !important; line-height: 1.25 !important;}
    .stMetric [data-testid="stMetricValue"] > div {white-space: normal !important; word-break: break-all !important;}
    .compact-metrics .stMetric label {font-size: 0.82rem !important;}
    .compact-metrics .stMetric [data-testid="stMetricValue"] {font-size: 0.95rem !important; line-height: 1.2 !important;}
    .compact-metrics .stMetric [data-testid="stMetricValue"] > div {white-space: normal !important; word-break: break-all !important;}
    h1, h2, h3 {color: #16324f;}
    .caption-box {padding: 0.8rem 1rem; background: #f7f9fc; border-radius: 10px; border: 1px solid #e8edf3;}
    .path-box {padding: 0.7rem 0.9rem; background: #f7f9fc; border: 1px solid #e8edf3; border-radius: 10px; margin-top: 0.35rem; margin-bottom: 0.75rem;}
    .path-box-title {font-size: 0.86rem; color: #516274; margin-bottom: 0.25rem;}
    .path-box-value {font-family: Consolas, Monaco, monospace; font-size: 0.9rem; white-space: nowrap; overflow-x: auto; overflow-y: hidden;}
    </style>
    """,
    unsafe_allow_html=True,
)


def try_parse_datetime(value: Any) -> pd.Timestamp | pd.NaT:
    if value is None:
        return pd.NaT
    text = str(value).strip()
    if not text:
        return pd.NaT
    ts = pd.to_datetime(text, errors="coerce", utc=True)
    if pd.isna(ts):
        return pd.NaT
    return ts.tz_convert(None)


def format_timestamp(value: Any) -> str:
    ts = try_parse_datetime(value)
    if pd.isna(ts):
        return "暂无"
    return ts.strftime("%Y-%m-%d %H:%M:%S")


def safe_read_text(path: str | Path) -> str:
    file_path = Path(path)
    if not file_path.exists():
        return ""
    for encoding in ("utf-8", "utf-8-sig", "gbk"):
        try:
            return file_path.read_text(encoding=encoding)
        except Exception:
            continue
    return ""


def extract_user_from_message(message: Any) -> str:
    text = str(message or "").strip()
    if not text:
        return ""
    match = RAW_USER_PATTERN.search(text)
    if match:
        return match.group(1).strip()
    return ""


@st.cache_data(show_spinner=False)
def load_csv_safe(path: str | Path) -> pd.DataFrame:
    file_path = Path(path)
    if not file_path.exists() or file_path.stat().st_size == 0:
        return pd.DataFrame()
    for encoding in ("utf-8-sig", "utf-8", "gbk"):
        try:
            return pd.read_csv(file_path, encoding=encoding)
        except Exception:
            continue
    return pd.DataFrame()


@st.cache_data(show_spinner=False)
def load_jsonl_safe(path: str | Path) -> pd.DataFrame:
    file_path = Path(path)
    rows: list[dict[str, Any]] = []
    if not file_path.exists():
        return pd.DataFrame()
    for encoding in ("utf-8", "utf-8-sig", "gbk"):
        try:
            with file_path.open("r", encoding=encoding) as file_obj:
                for line in file_obj:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        parsed = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(parsed, dict):
                        rows.append(parsed)
            break
        except Exception:
            rows = []
            continue
    return pd.DataFrame(rows)


@st.cache_data(show_spinner=False)
def load_raw_logs(path: str | Path) -> pd.DataFrame:
    file_path = Path(path)
    if not file_path.exists():
        return pd.DataFrame()

    rows: list[dict[str, Any]] = []
    text = safe_read_text(file_path)
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        received_at = None
        payload_text = line
        if line.startswith("[") and "]" in line:
            prefix, _, rest = line.partition("]")
            received_at = prefix.lstrip("[").strip()
            payload_text = rest.strip()
        try:
            payload = ast.literal_eval(payload_text)
        except Exception:
            payload = {"message": payload_text}

        if not isinstance(payload, dict):
            payload = {"message": str(payload)}

        raw_log = payload.get("raw_log") if isinstance(payload.get("raw_log"), dict) else payload
        fields = raw_log.get("fields") if isinstance(raw_log, dict) else {}
        host = raw_log.get("host") if isinstance(raw_log, dict) else {}
        log_info = raw_log.get("log") if isinstance(raw_log, dict) else {}
        source_file = ""
        if isinstance(log_info, dict):
            file_info = log_info.get("file")
            if isinstance(file_info, dict):
                source_file = str(file_info.get("path") or "")

        log_type = ""
        for candidate in [
            raw_log.get("log_type") if isinstance(raw_log, dict) else None,
            fields.get("log_type") if isinstance(fields, dict) else None,
            raw_log.get("type") if isinstance(raw_log, dict) else None,
        ]:
            if candidate:
                log_type = str(candidate).strip().lower()
                break
        if not log_type:
            log_type = "unknown"

        event_time = None
        if isinstance(raw_log, dict):
            event_time = raw_log.get("@timestamp") or raw_log.get("timestamp")
        message = ""
        if isinstance(raw_log, dict):
            message = str(raw_log.get("message") or raw_log.get("msg") or raw_log.get("log") or "")
        if not message:
            message = str(payload.get("message") or "")

        rows.append(
            {
                "received_time": received_at,
                "event_time": event_time,
                "display_time": event_time or received_at,
                "host_name": str(host.get("name") or "") if isinstance(host, dict) else "",
                "log_type": log_type,
                "user_name": extract_user_from_message(message),
                "message": message,
                "source_file": source_file,
                "is_system_error": bool(payload.get("error") and payload.get("stage")),
                "raw_record": raw_log if isinstance(raw_log, dict) else payload,
            }
        )

    df = pd.DataFrame(rows)
    if df.empty:
        return df
    df["display_dt"] = df["display_time"].apply(try_parse_datetime)
    df["received_dt"] = df["received_time"].apply(try_parse_datetime)
    df = df.sort_values(by=["display_dt", "received_dt"], ascending=False, na_position="last")
    return df.reset_index(drop=True)


@st.cache_data(show_spinner=False)
def load_structured_datasets() -> dict[str, pd.DataFrame]:
    datasets = {
        "logon": load_csv_safe(LOGON_CSV),
        "file": load_csv_safe(FILE_CSV),
        "http": load_csv_safe(HTTP_CSV),
        "email": load_csv_safe(EMAIL_CSV),
    }
    for log_type, df in datasets.items():
        if not df.empty:
            df["_log_type"] = log_type
            if "date" in df.columns:
                df["_dt"] = df["date"].apply(try_parse_datetime)
    return datasets


@st.cache_data(show_spinner=False)
def load_failed_logs() -> pd.DataFrame:
    df = load_jsonl_safe(FAILED_TO_PARSE_JSONL)
    if df.empty:
        return df
    if "time" in df.columns:
        df["_dt"] = df["time"].apply(try_parse_datetime)
    return df.sort_values(by="_dt", ascending=False, na_position="last").reset_index(drop=True)


@st.cache_data(show_spinner=False)
def load_cluster_stats() -> pd.DataFrame:
    df = load_csv_safe(DRAIN_CLUSTER_STATS_CSV)
    if df.empty:
        return df
    if "log_count" in df.columns:
        df["log_count"] = pd.to_numeric(df["log_count"], errors="coerce").fillna(0).astype(int)
    for col in ["first_seen", "last_seen"]:
        if col in df.columns:
            df[f"_{col}_dt"] = df[col].apply(try_parse_datetime)
    return df.sort_values(by="log_count", ascending=False).reset_index(drop=True)


@st.cache_data(show_spinner=False)
def load_cluster_events() -> pd.DataFrame:
    df = load_jsonl_safe(DRAIN_CLUSTERS_JSONL)
    if df.empty:
        return df
    if "time" in df.columns:
        df["_dt"] = df["time"].apply(try_parse_datetime)
    return df.sort_values(by="_dt", ascending=False, na_position="last").reset_index(drop=True)


def build_structured_summary(row: pd.Series) -> str:
    log_type = row.get("_log_type")
    if log_type == "logon":
        return f"{row.get('user', '')} @ {row.get('pc', '')} -> {row.get('activity', '')}"
    if log_type == "file":
        return f"{row.get('user', '')} {row.get('activity', '')} {row.get('filename', '')}"
    if log_type == "http":
        return f"{row.get('user', '')} -> {row.get('url', '')}"
    if log_type == "email":
        return f"{row.get('user', '')} -> {row.get('to', '')}"
    return "结构化记录"


@st.cache_data(show_spinner=False)
def build_combined_structured_rows() -> pd.DataFrame:
    datasets = load_structured_datasets()
    combined: list[pd.DataFrame] = []
    for log_type, df in datasets.items():
        if df.empty:
            continue
        current = df.copy()
        current["log_type"] = log_type
        current["summary"] = current.apply(build_structured_summary, axis=1)
        combined.append(
            current[[col for col in current.columns if col in {"date", "log_type", "summary", "user", "pc", "_dt"}]]
        )
    if not combined:
        return pd.DataFrame(columns=["date", "log_type", "summary", "user", "pc", "_dt"])
    return pd.concat(combined, ignore_index=True).sort_values(by="_dt", ascending=False, na_position="last")


@st.cache_data(show_spinner=False)
def get_runtime_snapshot() -> dict[str, Any]:
    raw_logs = load_raw_logs(RAW_LOG_FILE)
    raw_only = raw_logs[~raw_logs["is_system_error"]] if not raw_logs.empty else raw_logs
    structured = load_structured_datasets()
    failed_logs = load_failed_logs()
    cluster_stats = load_cluster_stats()
    combined_structured = build_combined_structured_rows()

    success_total = int(sum(len(df) for df in structured.values()))
    failed_total = int(len(failed_logs))
    raw_total = int(len(raw_only)) if raw_only is not None and not raw_only.empty else 0
    cluster_total = int(len(cluster_stats)) if not cluster_stats.empty else 0

    today = pd.Timestamp.now().normalize()
    today_raw = int((raw_only["display_dt"] >= today).sum()) if raw_total else 0
    today_failed = int((failed_logs["_dt"] >= today).sum()) if failed_total else 0

    per_type_counts = {
        "logon": len(structured["logon"]),
        "file": len(structured["file"]),
        "email": len(structured["email"]),
        "http": len(structured["http"]),
    }

    return {
        "raw_logs": raw_logs,
        "raw_only": raw_only,
        "structured": structured,
        "failed_logs": failed_logs,
        "cluster_stats": cluster_stats,
        "cluster_events": load_cluster_events(),
        "combined_structured": combined_structured,
        "metrics": {
            "raw_total": raw_total,
            "success_total": success_total,
            "failed_total": failed_total,
            "cluster_total": cluster_total,
            "today_raw": today_raw,
            "today_failed": today_failed,
            "per_type_counts": per_type_counts,
            "fallback_total": failed_total,
        },
    }


def count_rows_safe(path: str | Path) -> int:
    file_path = Path(path)
    if not file_path.exists() or file_path.stat().st_size == 0:
        return 0
    suffix = file_path.suffix.lower()
    if suffix == ".csv":
        return len(load_csv_safe(file_path))
    if suffix == ".jsonl":
        return len(load_jsonl_safe(file_path))
    return len([line for line in safe_read_text(file_path).splitlines() if line.strip()])


def get_latest_update_time(path: str | Path) -> str:
    file_path = Path(path)
    if not file_path.exists():
        return "暂无"
    return datetime.fromtimestamp(file_path.stat().st_mtime).strftime("%Y-%m-%d %H:%M:%S")


def extract_domain(value: Any) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    try:
        parsed = urlparse(text)
        return parsed.netloc or parsed.path.split("/")[0]
    except Exception:
        return ""


def filter_by_date(df: pd.DataFrame, column: str, selected_range: tuple[date, date] | None) -> pd.DataFrame:
    if df.empty or selected_range is None or column not in df.columns:
        return df
    start_date, end_date = selected_range
    if pd.isna(start_date) or pd.isna(end_date):
        return df
    return df[df[column].dt.date.between(start_date, end_date)]


def render_metric_row(items: list[tuple[str, Any]]) -> None:
    columns = st.columns(len(items))
    for column, (label, value) in zip(columns, items):
        column.metric(label, value)


def render_compact_metric_row(items: list[tuple[str, Any]]) -> None:
    st.markdown('<div class="compact-metrics">', unsafe_allow_html=True)
    render_metric_row(items)
    st.markdown("</div>", unsafe_allow_html=True)


def render_scrollable_path(label: str, value: str) -> None:
    safe_value = str(value or "")
    st.markdown(
        f"""
        <div class="path-box">
            <div class="path-box-title">{label}</div>
            <div class="path-box-value">{safe_value}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_table_limit_controls(prefix: str, default_recent: int = 5000, default_rows: int = 50) -> tuple[int, int]:
    col1, col2 = st.columns(2)
    with col1:
        recent_limit = st.selectbox(
            "仅查看最近 N 条",
            [500, 1000, 5000, 10000],
            index=[500, 1000, 5000, 10000].index(default_recent) if default_recent in [500, 1000, 5000, 10000] else 2,
            key=f"{prefix}_recent_limit",
        )
    with col2:
        display_rows = st.selectbox(
            "表格显示条数",
            [20, 50, 100, 200],
            index=[20, 50, 100, 200].index(default_rows) if default_rows in [20, 50, 100, 200] else 1,
            key=f"{prefix}_display_rows",
        )
    return int(recent_limit), int(display_rows)


def paginate_dataframe(df: pd.DataFrame, prefix: str, page_size: int) -> tuple[pd.DataFrame, int, int]:
    if df.empty:
        return df, 1, 1
    total_pages = max(1, (len(df) + page_size - 1) // page_size)
    page = st.number_input(
        "页码",
        min_value=1,
        max_value=total_pages,
        value=1,
        step=1,
        key=f"{prefix}_page",
    )
    start = (int(page) - 1) * page_size
    end = start + page_size
    return df.iloc[start:end], int(page), total_pages


def show_empty_state(message: str) -> None:
    st.info(message)


def show_missing_file_hint(file_key: str, fallback_message: str) -> None:
    label, path = DATA_FILE_MAP[file_key]
    if Path(path).exists():
        show_empty_state(fallback_message)
    else:
        show_empty_state(f"未检测到 {label}：`{path}`。{fallback_message}")


def render_page_intro(text: str) -> None:
    st.markdown(f"<div class='caption-box'>{text}</div>", unsafe_allow_html=True)


def dataframe_to_csv_bytes(df: pd.DataFrame) -> bytes:
    return df.to_csv(index=False).encode("utf-8-sig")


def render_download_button(df: pd.DataFrame, label: str, file_name: str, key: str) -> None:
    if df.empty:
        return
    st.download_button(
        label=label,
        data=dataframe_to_csv_bytes(df),
        file_name=file_name,
        mime="text/csv",
        key=key,
    )


def get_file_size_text(path: str | Path) -> str:
    file_path = Path(path)
    if not file_path.exists():
        return "不存在"
    size = file_path.stat().st_size
    if size < 1024:
        return f"{size} B"
    if size < 1024 * 1024:
        return f"{size / 1024:.1f} KB"
    return f"{size / (1024 * 1024):.2f} MB"


def build_file_status_table() -> pd.DataFrame:
    rows = []
    for label, path in DATA_FILE_MAP.values():
        file_path = Path(path)
        rows.append(
            {
                "文件": label,
                "路径": str(file_path),
                "状态": "🟢 存在" if file_path.exists() else "🔴 不存在",
                "文件大小": get_file_size_text(file_path),
                "最后修改时间": get_latest_update_time(file_path),
                "记录条数": count_rows_safe(file_path),
            }
        )
    return pd.DataFrame(rows)


def section_header(title: str, description: str) -> None:
    st.subheader(title)
    st.markdown(f"<div class='caption-box'>{description}</div>", unsafe_allow_html=True)


def render_bar_chart(
    df: pd.DataFrame,
    x: str,
    y: str,
    title: str,
    color: str | None = None,
    horizontal: bool = False,
) -> None:
    if df.empty:
        show_empty_state("暂无可展示图表数据。")
        return
    encode_x = alt.X(f"{x}:N", title=x) if not horizontal else alt.X(f"{y}:Q", title=y)
    encode_y = alt.Y(f"{y}:Q", title=y) if not horizontal else alt.Y(f"{x}:N", sort="-x", title=x)
    chart = (
        alt.Chart(df)
        .mark_bar(cornerRadiusTopLeft=4, cornerRadiusTopRight=4)
        .encode(
            x=encode_x,
            y=encode_y,
            color=alt.Color(f"{color}:N", legend=None) if color else alt.value("#4C78A8"),
            tooltip=list(df.columns),
        )
        .properties(title=title, height=320)
    )
    st.altair_chart(chart, use_container_width=True)


def render_donut_chart(df: pd.DataFrame, category_col: str, value_col: str, title: str) -> None:
    if df.empty:
        show_empty_state("暂无可展示图表数据。")
        return
    chart = (
        alt.Chart(df)
        .mark_arc(innerRadius=70)
        .encode(
            theta=alt.Theta(f"{value_col}:Q"),
            color=alt.Color(f"{category_col}:N"),
            tooltip=list(df.columns),
        )
        .properties(title=title, height=320)
    )
    st.altair_chart(chart, use_container_width=True)


def render_timeline_chart(df: pd.DataFrame, dt_col: str, title: str, freq: str = "H") -> None:
    if df.empty or dt_col not in df.columns:
        show_empty_state("暂无时间序列数据。")
        return
    current = df.dropna(subset=[dt_col]).copy()
    if current.empty:
        show_empty_state("暂无时间序列数据。")
        return
    current["time_bucket"] = current[dt_col].dt.floor(freq)
    trend = current.groupby("time_bucket").size().reset_index(name="count")
    chart = (
        alt.Chart(trend)
        .mark_line(point=True, color="#4C78A8")
        .encode(
            x=alt.X("time_bucket:T", title="时间"),
            y=alt.Y("count:Q", title="数量"),
            tooltip=["time_bucket:T", "count:Q"],
        )
        .properties(title=title, height=320)
    )
    st.altair_chart(chart, use_container_width=True)


def render_system_overview(snapshot: dict[str, Any]) -> None:
    metrics = snapshot["metrics"]
    raw_only = snapshot["raw_only"]
    combined_structured = snapshot["combined_structured"]
    failed_logs = snapshot["failed_logs"]
    cluster_stats = snapshot["cluster_stats"]

    st.title(APP_TITLE)
    st.caption(APP_SUBTITLE)
    render_page_intro("用于展示多源日志预处理系统的整体运行概况，包括日志接收、结构化输出、失败兜底与模板聚类结果。")

    section_header("系统流程说明", "Filebeat / Logstash -> Python Receiver -> Dispatcher + Parsers -> CSV / Failed Logs / Drain Clusters")

    render_metric_row(
        [
            ("原始日志总数", metrics["raw_total"]),
            ("结构化成功总数", metrics["success_total"]),
            ("解析失败总数", metrics["failed_total"]),
            ("模板簇总数", metrics["cluster_total"]),
            ("今日新增日志", metrics["today_raw"]),
            ("今日新增失败日志", metrics["today_failed"]),
        ]
    )

    st.markdown("**数据更新时间总览**")
    update_df = pd.DataFrame(
        [
            {"数据对象": "原始日志", "最近更新时间": format_timestamp(raw_only["display_dt"].dropna().max() if not raw_only.empty else None)},
            {"数据对象": "结构化结果", "最近更新时间": format_timestamp(combined_structured["_dt"].dropna().max() if not combined_structured.empty else None)},
            {"数据对象": "失败日志池", "最近更新时间": format_timestamp(failed_logs["_dt"].dropna().max() if not failed_logs.empty else None)},
            {"数据对象": "Drain 聚类统计", "最近更新时间": format_timestamp(cluster_stats["_last_seen_dt"].dropna().max() if not cluster_stats.empty and "_last_seen_dt" in cluster_stats.columns else None)},
        ]
    )
    st.dataframe(update_df, use_container_width=True, hide_index=True)

    chart_left, chart_right = st.columns(2)
    with chart_left:
        counts_df = pd.DataFrame(
            [{"log_type": key, "count": value} for key, value in metrics["per_type_counts"].items()]
        )
        render_bar_chart(counts_df, "log_type", "count", "各类结构化日志数量")
    with chart_right:
        result_df = pd.DataFrame(
            [
                {"result": "解析成功", "count": metrics["success_total"]},
                {"result": "解析失败", "count": metrics["failed_total"]},
                {"result": "unknown / fallback", "count": metrics["fallback_total"]},
            ]
        )
        render_donut_chart(result_df, "result", "count", "解析结果占比")

    recent_left, recent_right = st.columns(2)
    with recent_left:
        st.markdown("**最近接收的原始日志**")
        if raw_only.empty:
            show_missing_file_hint("raw", "无法展示最近接收记录。")
        else:
            display = (
                raw_only.sort_values(by="display_dt", ascending=False, na_position="last")
                [["display_time", "host_name", "log_type", "message", "source_file"]]
                .head(10)
            )
            st.dataframe(
                display.rename(columns={"display_time": "time", "host_name": "host.name"}),
                use_container_width=True,
                hide_index=True,
            )
    with recent_right:
        st.markdown("**最近新增的结构化结果**")
        if combined_structured.empty:
            show_empty_state("暂无结构化结果。")
        else:
            display = (
                combined_structured.sort_values(by="_dt", ascending=False, na_position="last")
                [["date", "log_type", "summary", "user", "pc"]]
                .head(10)
            )
            st.dataframe(display, use_container_width=True, hide_index=True)


def render_raw_logs_page(snapshot: dict[str, Any]) -> None:
    raw_logs = snapshot["raw_only"]
    st.title("原始日志接收")
    st.caption("展示 receiver 侧日志接收结果，证明日志已经进入当前预处理系统。")
    render_page_intro("用于查看原始日志是否成功进入接收器，并支持按日志类型和关键词进行筛选。")

    if raw_logs.empty:
        show_missing_file_hint("raw", "未检测到可展示的接收记录。")
        return

    latest_time = raw_logs["display_dt"].dropna().max()
    recent_hosts = raw_logs["host_name"].replace("", pd.NA).dropna()
    source_host = recent_hosts.iloc[0] if not recent_hosts.empty else "未知"

    render_metric_row(
        [
            ("最近接收时间", format_timestamp(latest_time)),
            ("原始日志总行数", len(raw_logs)),
            ("最近接收来源主机", source_host),
            ("当前接收总数", len(raw_logs)),
        ]
    )
    render_scrollable_path("原始日志文件路径", str(Path(RAW_LOG_FILE)))
    recent_limit, display_rows = render_table_limit_controls("raw_logs", default_recent=5000, default_rows=50)

    filter_seed = raw_logs.copy()
    filter_col1, filter_col2, filter_col3, filter_col4, filter_col5 = st.columns([0.9, 1.0, 1.1, 1.0, 1.2])
    with filter_col1:
        log_type_options = ["全部"] + sorted(raw_logs["log_type"].fillna("unknown").unique().tolist())
        selected_log_type = st.selectbox("log_type", log_type_options)
        if selected_log_type != "全部":
            filter_seed = filter_seed[filter_seed["log_type"] == selected_log_type]
    with filter_col2:
        user_options = ["全部"] + sorted(filter_seed["user_name"].replace("", pd.NA).dropna().astype(str).unique().tolist())
        selected_user = st.selectbox("user", user_options)
    with filter_col3:
        keyword = st.text_input("关键词搜索", placeholder="输入 message / host / path")
    with filter_col4:
        user_keyword = st.text_input("用户名搜索", placeholder="输入 user / linux_user / 用户名")
    with filter_col5:
        min_dt = raw_logs["display_dt"].dropna().min()
        max_dt = raw_logs["display_dt"].dropna().max()
        if pd.isna(min_dt) or pd.isna(max_dt):
            date_range = None
            st.caption("时间范围：当前日志未包含可解析时间字段")
        else:
            date_range = st.date_input("时间范围", value=(min_dt.date(), max_dt.date()))

    filtered = raw_logs.copy()
    if selected_log_type != "全部":
        filtered = filtered[filtered["log_type"] == selected_log_type]
    if selected_user != "全部":
        filtered = filtered[filtered["user_name"] == selected_user]
    if keyword:
        keyword_lower = keyword.lower()
        filtered = filtered[
            filtered["message"].fillna("").str.lower().str.contains(keyword_lower)
            | filtered["host_name"].fillna("").str.lower().str.contains(keyword_lower)
            | filtered["source_file"].fillna("").str.lower().str.contains(keyword_lower)
        ]
    if user_keyword:
        user_keyword_lower = user_keyword.lower()
        filtered = filtered[
            filtered["user_name"].fillna("").str.lower().str.contains(user_keyword_lower)
            | filtered["message"].fillna("").str.lower().str.contains(user_keyword_lower)
        ]
    if isinstance(date_range, tuple) and len(date_range) == 2:
        filtered = filter_by_date(filtered, "display_dt", date_range)
    filtered = filtered.sort_values(by="display_dt", ascending=False, na_position="last").head(recent_limit)
    paged_filtered, current_page, total_pages = paginate_dataframe(filtered, "raw_logs", display_rows)
    st.caption(f"当前筛选结果共 {len(filtered)} 条，当前第 {current_page} / {total_pages} 页。")

    st.dataframe(
        paged_filtered[["display_time", "host_name", "log_type", "user_name", "message", "source_file"]]
        .rename(columns={"display_time": "time", "host_name": "host.name", "user_name": "user"}),
        use_container_width=True,
        hide_index=True,
    )

    st.markdown("**原始记录详情**")
    detail_candidates = paged_filtered.head(min(100, display_rows * 2)).copy()
    if detail_candidates.empty:
        show_empty_state("当前筛选条件下暂无可查看的原始记录详情。")
    else:
        detail_options = {
            f"{row.display_time} | {row.log_type} | {str(row.user_name or '-')} | {str(row.message)[:50]}": index
            for index, row in detail_candidates.iterrows()
        }
        selected_label = st.selectbox("选择一条原始日志", list(detail_options.keys()), key="raw_detail_selector")
        selected_row = detail_candidates.loc[detail_options[selected_label]]
        st.json(selected_row.get("raw_record", {}))

    render_timeline_chart(filtered, "display_dt", "日志接收趋势", freq="H")


def render_structured_results_page(snapshot: dict[str, Any]) -> None:
    datasets = snapshot["structured"]
    st.title("结构化结果展示")
    st.caption("展示各 parser 输出的标准化结果，不同日志类型使用 Tabs 分开展示。")
    render_page_intro("用于展示 Logon、File、HTTP、Email 四类日志的结构化解析结果。")

    tabs = st.tabs(["Logon", "File", "HTTP", "Email"])

    with tabs[0]:
        df = datasets["logon"]
        if df.empty:
            show_missing_file_hint("logon", "请先运行 Logon 解析流程。")
        else:
            st.markdown("**Logon 说明**：展示登录 / 登出行为的结构化结果。")
            recent_limit, display_rows = render_table_limit_controls("logon_table", default_recent=1000, default_rows=20)
            render_metric_row(
                [
                    ("Logon 总数", int((df["activity"] == "Logon").sum())),
                    ("Logoff 总数", int((df["activity"] == "Logoff").sum())),
                    ("用户数", df["user"].nunique()),
                    ("主机数", df["pc"].nunique()),
                ]
            )
            c1, c2, c3, c4, c5 = st.columns(5)
            with c1:
                user = st.selectbox("user", ["全部"] + sorted(df["user"].dropna().astype(str).unique().tolist()), key="logon_user")
            with c2:
                pc = st.selectbox("pc", ["全部"] + sorted(df["pc"].dropna().astype(str).unique().tolist()), key="logon_pc")
            with c3:
                activity = st.selectbox(
                    "activity",
                    ["全部"] + sorted(df["activity"].dropna().astype(str).unique().tolist()),
                    key="logon_activity",
                )
            with c4:
                user_search = st.text_input("用户名搜索", key="logon_user_search", placeholder="模糊搜索 user")
            with c5:
                date_range = (
                    st.date_input(
                        "时间范围",
                        value=(df["_dt"].dropna().min().date(), df["_dt"].dropna().max().date()),
                        key="logon_date",
                    )
                    if df["_dt"].notna().any()
                    else None
                )
            filtered = df.copy()
            if user != "全部":
                filtered = filtered[filtered["user"] == user]
            if pc != "全部":
                filtered = filtered[filtered["pc"] == pc]
            if activity != "全部":
                filtered = filtered[filtered["activity"] == activity]
            if user_search:
                filtered = filtered[filtered["user"].fillna("").str.contains(user_search, case=False)]
            if isinstance(date_range, tuple) and len(date_range) == 2:
                filtered = filter_by_date(filtered, "_dt", date_range)
            filtered = filtered.sort_values(by="_dt", ascending=False, na_position="last").head(recent_limit)
            st.markdown("**最近新增记录**")
            st.dataframe(
                filtered[["id", "date", "user", "pc", "activity"]].head(min(10, display_rows)),
                use_container_width=True,
                hide_index=True,
            )
            render_download_button(filtered[["id", "date", "user", "pc", "activity"]], "下载当前 Logon 结果", "logon_filtered.csv", "download_logon")
            st.dataframe(filtered[["id", "date", "user", "pc", "activity"]].head(display_rows), use_container_width=True, hide_index=True)
            left, right = st.columns(2)
            with left:
                top_users = filtered.groupby("user").size().reset_index(name="count").sort_values("count", ascending=False).head(10)
                render_bar_chart(top_users, "user", "count", "用户登录次数 Top N", horizontal=True)
            with right:
                activity_dist = filtered.groupby("activity").size().reset_index(name="count")
                render_donut_chart(activity_dist, "activity", "count", "Logon / Logoff 分布")

    with tabs[1]:
        df = datasets["file"]
        if df.empty:
            show_missing_file_hint("file", "请先运行 File 解析流程。")
        else:
            st.markdown("**File 说明**：展示文件操作行为的结构化结果。")
            recent_limit, display_rows = render_table_limit_controls("file_table", default_recent=1000, default_rows=20)
            series = df["activity"].fillna("")
            render_metric_row(
                [
                    ("文件操作总数", len(df)),
                    ("create 数", int((series == "create").sum())),
                    ("modify 数", int((series == "modify").sum())),
                    ("delete 数", int((series == "delete").sum())),
                    ("chmod 数", int((series == "chmod").sum())),
                ]
            )
            c1, c2, c3, c4, c5 = st.columns(5)
            with c1:
                user = st.selectbox("user", ["全部"] + sorted(df["user"].dropna().astype(str).unique().tolist()), key="file_user")
            with c2:
                pc = st.selectbox("pc", ["全部"] + sorted(df["pc"].dropna().astype(str).unique().tolist()), key="file_pc")
            with c3:
                activity = st.selectbox(
                    "activity",
                    ["全部"] + sorted(df["activity"].dropna().astype(str).unique().tolist()),
                    key="file_activity",
                )
            with c4:
                user_search = st.text_input("用户名搜索", key="file_user_search", placeholder="模糊搜索 user")
            with c5:
                filename_keyword = st.text_input("filename 关键词", key="file_keyword")
            filtered = df.copy()
            if user != "全部":
                filtered = filtered[filtered["user"] == user]
            if pc != "全部":
                filtered = filtered[filtered["pc"] == pc]
            if activity != "全部":
                filtered = filtered[filtered["activity"] == activity]
            if user_search:
                filtered = filtered[filtered["user"].fillna("").str.contains(user_search, case=False)]
            if filename_keyword:
                filtered = filtered[filtered["filename"].fillna("").str.contains(filename_keyword, case=False)]
            filtered = filtered.sort_values(by="_dt", ascending=False, na_position="last").head(recent_limit)
            st.markdown("**最近新增记录**")
            st.dataframe(
                filtered[["id", "date", "user", "pc", "filepath", "filename", "activity"]].head(min(10, display_rows)),
                use_container_width=True,
                hide_index=True,
            )
            render_download_button(filtered[["id", "date", "user", "pc", "filepath", "filename", "activity"]], "下载当前 File 结果", "file_filtered.csv", "download_file")
            st.dataframe(
                filtered[["id", "date", "user", "pc", "filepath", "filename", "activity"]].head(display_rows),
                use_container_width=True,
                hide_index=True,
            )
            left, right = st.columns(2)
            with left:
                activity_dist = filtered.groupby("activity").size().reset_index(name="count")
                render_bar_chart(activity_dist, "activity", "count", "文件操作类型分布")
            with right:
                top_users = filtered.groupby("user").size().reset_index(name="count").sort_values("count", ascending=False).head(10)
                render_bar_chart(top_users, "user", "count", "用户文件操作次数 Top N", horizontal=True)

    with tabs[2]:
        df = datasets["http"]
        if df.empty:
            show_missing_file_hint("http", "请先运行 HTTP 解析流程。")
        else:
            st.markdown("**HTTP 说明**：展示网页访问行为的结构化结果。")
            recent_limit, display_rows = render_table_limit_controls("http_table", default_recent=1000, default_rows=20)
            current = df.copy()
            current["url"] = current.get("url", "").fillna("") if "url" in current.columns else ""
            current["domain"] = current["url"].apply(extract_domain)
            render_metric_row(
                [
                    ("HTTP 总访问数", len(current)),
                    ("用户数", current["user"].nunique()),
                    ("主机数", current["pc"].nunique()),
                    ("域名数", current["domain"].replace("", pd.NA).dropna().nunique()),
                ]
            )
            c1, c2, c3, c4, c5 = st.columns(5)
            with c1:
                user = st.selectbox("user", ["全部"] + sorted(current["user"].dropna().astype(str).unique().tolist()), key="http_user")
            with c2:
                pc = st.selectbox("pc", ["全部"] + sorted(current["pc"].dropna().astype(str).unique().tolist()), key="http_pc")
            with c3:
                url_keyword = st.text_input("URL 关键词", key="http_url_keyword")
            with c4:
                user_search = st.text_input("用户名搜索", key="http_user_search", placeholder="模糊搜索 user")
            with c5:
                domain = st.selectbox(
                    "域名",
                    ["全部"] + sorted(current["domain"].replace("", pd.NA).dropna().unique().tolist()),
                    key="http_domain",
                )
            filtered = current.copy()
            if user != "全部":
                filtered = filtered[filtered["user"] == user]
            if pc != "全部":
                filtered = filtered[filtered["pc"] == pc]
            if user_search:
                filtered = filtered[filtered["user"].fillna("").str.contains(user_search, case=False)]
            if url_keyword:
                filtered = filtered[filtered["url"].fillna("").str.contains(url_keyword, case=False)]
            if domain != "全部":
                filtered = filtered[filtered["domain"] == domain]
            filtered = filtered.sort_values(by="_dt", ascending=False, na_position="last").head(recent_limit)
            st.markdown("**最近新增记录**")
            st.dataframe(
                filtered[["id", "date", "user", "pc", "url", "domain"]].head(min(10, display_rows)),
                use_container_width=True,
                hide_index=True,
            )
            render_download_button(filtered[["id", "date", "user", "pc", "url", "domain"]], "下载当前 HTTP 结果", "http_filtered.csv", "download_http")
            st.dataframe(filtered[["id", "date", "user", "pc", "url", "domain"]].head(display_rows), use_container_width=True, hide_index=True)
            left, right = st.columns(2)
            with left:
                top_users = filtered.groupby("user").size().reset_index(name="count").sort_values("count", ascending=False).head(10)
                render_bar_chart(top_users, "user", "count", "用户 HTTP 访问次数 Top N", horizontal=True)
            with right:
                top_domains = filtered.groupby("domain").size().reset_index(name="count").sort_values("count", ascending=False).head(10)
                render_bar_chart(top_domains, "domain", "count", "域名访问 Top N", horizontal=True)

    with tabs[3]:
        df = datasets["email"]
        if df.empty:
            show_missing_file_hint("email", "请先运行 Email 解析流程。")
        else:
            st.markdown("**Email 说明**：展示邮件行为的结构化结果。")
            recent_limit, display_rows = render_table_limit_controls("email_table", default_recent=1000, default_rows=20)
            current = df.copy()
            if "attachments" not in current.columns:
                current["attachments"] = 0
            current["has_attachment"] = pd.to_numeric(current.get("attachments", 0), errors="coerce").fillna(0) > 0
            render_metric_row(
                [
                    ("邮件总数", len(current)),
                    ("发件用户数", current["user"].nunique()),
                    ("含附件邮件数", int(current["has_attachment"].sum())),
                ]
            )
            c1, c2, c3, c4, c5 = st.columns(5)
            with c1:
                user = st.selectbox("user", ["全部"] + sorted(current["user"].dropna().astype(str).unique().tolist()), key="email_user")
            with c2:
                sender = st.selectbox("from", ["全部"] + sorted(current["from"].dropna().astype(str).unique().tolist()), key="email_from")
            with c3:
                to_keyword = st.text_input("to 关键词", key="email_to")
            with c4:
                user_search = st.text_input("用户名搜索", key="email_user_search", placeholder="模糊搜索 user")
            with c5:
                attachment_choice = st.selectbox("是否有附件", ["全部", "有附件", "无附件"], key="email_attach")
            filtered = current.copy()
            if user != "全部":
                filtered = filtered[filtered["user"] == user]
            if sender != "全部":
                filtered = filtered[filtered["from"] == sender]
            if user_search:
                filtered = filtered[filtered["user"].fillna("").str.contains(user_search, case=False)]
            if to_keyword:
                filtered = filtered[filtered["to"].fillna("").str.contains(to_keyword, case=False)]
            if attachment_choice == "有附件":
                filtered = filtered[filtered["has_attachment"]]
            elif attachment_choice == "无附件":
                filtered = filtered[~filtered["has_attachment"]]
            filtered = filtered.sort_values(by="_dt", ascending=False, na_position="last").head(recent_limit)
            st.markdown("**最近新增记录**")
            st.dataframe(
                filtered[["id", "date", "user", "pc", "to", "from", "attachments"]].head(min(10, display_rows)),
                use_container_width=True,
                hide_index=True,
            )
            render_download_button(filtered[["id", "date", "user", "pc", "to", "cc", "bcc", "from", "size", "attachments"]], "下载当前 Email 结果", "email_filtered.csv", "download_email")
            st.dataframe(
                filtered[["id", "date", "user", "pc", "to", "cc", "bcc", "from", "size", "attachments"]].head(display_rows),
                use_container_width=True,
                hide_index=True,
            )
            left, right = st.columns(2)
            with left:
                top_users = filtered.groupby("user").size().reset_index(name="count").sort_values("count", ascending=False).head(10)
                render_bar_chart(top_users, "user", "count", "用户邮件发送次数 Top N", horizontal=True)
            with right:
                attach_dist = (
                    filtered.assign(label=filtered["has_attachment"].map({True: "含附件", False: "无附件"}))
                    .groupby("label")
                    .size()
                    .reset_index(name="count")
                )
                render_donut_chart(attach_dist, "label", "count", "含附件 / 不含附件占比")


def render_failure_and_drain_page(snapshot: dict[str, Any]) -> None:
    failed_logs = snapshot["failed_logs"]
    cluster_stats = snapshot["cluster_stats"]
    cluster_events = snapshot["cluster_events"]

    st.title("解析失败与 Drain 聚类")
    st.caption("展示系统对未知日志和解析失败日志的兜底处理能力，是预处理阶段的亮点页面。")
    render_page_intro("用于展示未知日志和解析失败日志的留存情况，以及基于模板聚类的兜底处理结果。")

    section_header("失败日志池", "记录 unknown_log_type 与 parse_failed 日志，保留原始 message 与 raw_log。")
    if failed_logs.empty:
        show_missing_file_hint("failed", "说明当前暂无失败日志或文件尚未生成。")
    else:
        recent_limit, display_rows = render_table_limit_controls("failed_logs_table", default_recent=5000, default_rows=50)
        source_counts = failed_logs["source"].fillna("unknown").value_counts()
        render_metric_row(
            [
                ("失败日志总数", len(failed_logs)),
                ("unknown_log_type 数", int(source_counts.get("unknown_log_type", 0))),
                ("http_parse_failed 数", int(source_counts.get("http_parse_failed", 0))),
                ("logon_parse_failed 数", int(source_counts.get("logon_parse_failed", 0))),
                (
                    "其他 parse_failed 数",
                    int(
                        len(failed_logs)
                        - source_counts.get("unknown_log_type", 0)
                        - source_counts.get("http_parse_failed", 0)
                        - source_counts.get("logon_parse_failed", 0)
                    ),
                ),
            ]
        )

        f1, f2, f3, f4 = st.columns(4)
        with f1:
            source = st.selectbox("source", ["全部"] + sorted(failed_logs["source"].fillna("unknown").unique().tolist()), key="failed_source")
        with f2:
            log_type = st.selectbox("log_type", ["全部"] + sorted(failed_logs["log_type"].fillna("unknown").unique().tolist()), key="failed_log_type")
        with f3:
            reason = st.selectbox("reason", ["全部"] + sorted(failed_logs["reason"].fillna("unknown").unique().tolist()), key="failed_reason")
        with f4:
            keyword = st.text_input("关键词搜索", placeholder="message / reason", key="failed_keyword")

        failed_filtered = failed_logs.copy()
        if source != "全部":
            failed_filtered = failed_filtered[failed_filtered["source"] == source]
        if log_type != "全部":
            failed_filtered = failed_filtered[failed_filtered["log_type"] == log_type]
        if reason != "全部":
            failed_filtered = failed_filtered[failed_filtered["reason"] == reason]
        if keyword:
            kw = keyword.lower()
            failed_filtered = failed_filtered[
                failed_filtered["message"].fillna("").str.lower().str.contains(kw)
                | failed_filtered["reason"].fillna("").str.lower().str.contains(kw)
            ]
        failed_filtered = failed_filtered.sort_values(by="_dt", ascending=False, na_position="last").head(recent_limit)
        paged_failed, current_page, total_pages = paginate_dataframe(failed_filtered, "failed_logs", display_rows)
        st.caption(f"当前筛选结果共 {len(failed_filtered)} 条，当前第 {current_page} / {total_pages} 页。")
        st.dataframe(
            paged_failed[["time", "source", "log_type", "reason", "message"]],
            use_container_width=True,
            hide_index=True,
        )
        render_download_button(
            failed_filtered[["time", "source", "log_type", "reason", "message"]],
            "下载失败日志表",
            "failed_to_parse_filtered.csv",
            "download_failed_logs",
        )
        if not failed_filtered.empty:
            options = {
                f"{row.time} | {row.source} | {str(row.message)[:60]}": index
                for index, row in paged_failed.head(min(100, display_rows * 2)).iterrows()
            }
            selected_label = st.selectbox("查看 raw_log 详情", list(options.keys()), key="failed_detail")
            selected_row = paged_failed.loc[options[selected_label]]
            st.json(selected_row.get("raw_log", {}))

    st.divider()
    section_header("Drain 聚类结果", "对于规则无法识别或解析失败的日志，系统会在记录失败原因后，将其送入模板聚类模块进行归并，以辅助后续规则扩展。")
    if cluster_stats.empty:
        show_missing_file_hint("drain_stats", "说明当前暂无聚类结果或文件尚未生成。")
    else:
        recent_limit, display_rows = render_table_limit_controls("cluster_stats_table", default_recent=5000, default_rows=50)
        recent_threshold = pd.Timestamp.now() - pd.Timedelta(days=1)
        recent_count = int((cluster_stats["_first_seen_dt"] >= recent_threshold).sum()) if "_first_seen_dt" in cluster_stats.columns else 0
        render_metric_row(
            [
                ("cluster 总数", len(cluster_stats)),
                ("unknown 类 cluster 数", int((cluster_stats["log_type"] == "unknown").sum())),
                ("http 失败类 cluster 数", int((cluster_stats["log_type"] == "http").sum())),
                ("最大 cluster 大小", int(cluster_stats["log_count"].max() if not cluster_stats.empty else 0)),
                ("最近新增 cluster 数", recent_count),
            ]
        )

        source_rows = []
        for source_name in sorted(cluster_stats["source"].fillna("unknown").unique().tolist()):
            source_cluster_count = int((cluster_stats["source"] == source_name).sum())
            source_log_count = int(cluster_stats.loc[cluster_stats["source"] == source_name, "log_count"].sum())
            source_rows.append({"source": source_name, "日志条数": source_log_count, "cluster 数": source_cluster_count})
        st.markdown("**source 维度统计**")
        st.dataframe(pd.DataFrame(source_rows), use_container_width=True, hide_index=True)

        c1, c2, c3, c4, c5 = st.columns(5)
        with c1:
            cluster_id = st.selectbox("cluster_id", ["全部"] + cluster_stats["cluster_id"].astype(str).tolist(), key="cluster_id_filter")
        with c2:
            source = st.selectbox("source", ["全部"] + sorted(cluster_stats["source"].fillna("unknown").unique().tolist()), key="cluster_source")
        with c3:
            log_type = st.selectbox("log_type", ["全部"] + sorted(cluster_stats["log_type"].fillna("unknown").unique().tolist()), key="cluster_log_type")
        with c4:
            min_log_count = int(st.number_input("最小 log_count", min_value=1, value=1, step=1, key="cluster_min_count"))
        with c5:
            template_keyword = st.text_input("模板关键词", key="cluster_keyword")

        cluster_filtered = cluster_stats.copy()
        if cluster_id != "全部":
            cluster_filtered = cluster_filtered[cluster_filtered["cluster_id"].astype(str) == cluster_id]
        if source != "全部":
            cluster_filtered = cluster_filtered[cluster_filtered["source"] == source]
        if log_type != "全部":
            cluster_filtered = cluster_filtered[cluster_filtered["log_type"] == log_type]
        cluster_filtered = cluster_filtered[cluster_filtered["log_count"] >= min_log_count]
        if template_keyword:
            cluster_filtered = cluster_filtered[cluster_filtered["template"].fillna("").str.contains(template_keyword, case=False)]
        cluster_filtered = cluster_filtered.sort_values(by="_last_seen_dt", ascending=False, na_position="last").head(recent_limit)

        st.dataframe(
            cluster_filtered[["cluster_id", "template", "log_count", "source", "log_type", "first_seen", "last_seen", "latest_log"]].head(display_rows),
            use_container_width=True,
            hide_index=True,
        )
        render_download_button(
            cluster_filtered[["cluster_id", "template", "log_count", "source", "log_type", "first_seen", "last_seen", "latest_log"]],
            "下载当前聚类统计",
            "drain_cluster_stats_filtered.csv",
            "download_cluster_stats",
        )

        left, right = st.columns(2)
        with left:
            top_clusters = cluster_filtered.sort_values("log_count", ascending=False).head(10)[["cluster_id", "log_count"]]
            render_bar_chart(top_clusters, "cluster_id", "log_count", "Top Cluster 柱状图")
        with right:
            source_dist = cluster_filtered.groupby("source").size().reset_index(name="count")
            render_donut_chart(source_dist, "source", "count", "source 分布图")

        if not cluster_events.empty:
            render_timeline_chart(cluster_events, "_dt", "Cluster 生成时间趋势", freq="H")
        else:
            render_timeline_chart(cluster_filtered, "_first_seen_dt", "Cluster 生成时间趋势", freq="H")

        if not cluster_filtered.empty:
            selected_cluster = st.selectbox("查看模板详情", cluster_filtered["cluster_id"].astype(str).head(min(100, display_rows * 2)).tolist(), key="cluster_detail")
            detail = cluster_filtered[cluster_filtered["cluster_id"].astype(str) == selected_cluster].iloc[0]
            st.json(
                {
                    "cluster_id": detail.get("cluster_id"),
                    "template": detail.get("template"),
                    "log_count": int(detail.get("log_count", 0)),
                    "source": detail.get("source"),
                    "log_type": detail.get("log_type"),
                    "first_seen": detail.get("first_seen"),
                    "last_seen": detail.get("last_seen"),
                    "latest_log": detail.get("latest_log"),
                }
            )
            if not cluster_events.empty and "cluster_id" in cluster_events.columns:
                samples = cluster_events[cluster_events["cluster_id"].astype(str) == selected_cluster][["raw_message", "latest_log"]].head(5)
                if not samples.empty:
                    st.markdown("**样例日志**")
                    st.dataframe(samples, use_container_width=True, hide_index=True)


def render_log_type_detail_page(snapshot: dict[str, Any]) -> None:
    raw_logs = snapshot["raw_only"]
    structured = snapshot["structured"]
    failed_logs = snapshot["failed_logs"]

    st.title("日志类型明细")
    st.caption("该页面用于评估各日志类型的解析效果，便于发现模板不匹配或日志质量问题。")
    render_page_intro("用于评估不同日志类型的解析数量、失败数量以及整体处理效果。")

    raw_counts = raw_logs["log_type"].value_counts().to_dict() if not raw_logs.empty else {}
    failed_counts = failed_logs["log_type"].value_counts().to_dict() if not failed_logs.empty else {}
    success_counts = {key: len(df) for key, df in structured.items()}

    rows = []
    for log_type in LOG_TYPE_ORDER:
        raw_count = int(raw_counts.get(log_type, 0))
        success_count = int(success_counts.get(log_type, 0))
        failed_count = int(failed_counts.get(log_type, 0))
        denominator = success_count + failed_count if success_count + failed_count > 0 else max(raw_count, 1)
        rows.append(
            {
                "log_type": log_type,
                "原始接收数": raw_count,
                "结构化成功数": success_count,
                "失败数": failed_count,
                "总处理量": success_count + failed_count,
                "成功率": round(success_count / denominator * 100, 2),
                "失败率": round(failed_count / denominator * 100, 2),
            }
        )
    detail_df = pd.DataFrame(rows)
    st.markdown("**汇总统计说明**：该页用于评估各日志类型的解析覆盖情况和失败情况，便于定位规则缺口与数据质量问题。")
    st.dataframe(detail_df, use_container_width=True, hide_index=True)

    left, right = st.columns(2)
    with left:
        melted = detail_df.melt(id_vars=["log_type"], value_vars=["结构化成功数", "失败数"], var_name="状态", value_name="count")
        chart = (
            alt.Chart(melted)
            .mark_bar()
            .encode(
                x=alt.X("log_type:N", title="日志类型"),
                y=alt.Y("count:Q", title="数量"),
                color=alt.Color("状态:N"),
                tooltip=["log_type", "状态", "count"],
            )
            .properties(title="各类型成功 / 失败对比", height=320)
        )
        st.altair_chart(chart, use_container_width=True)
    with right:
        render_bar_chart(detail_df[["log_type", "成功率"]], "log_type", "成功率", "各类型成功率")

    if not raw_logs.empty:
        render_timeline_chart(raw_logs, "display_dt", "日志数量趋势图", freq="H")


def render_runtime_status_page(snapshot: dict[str, Any]) -> None:
    structured = snapshot["structured"]
    failed_logs = snapshot["failed_logs"]
    raw_only = snapshot["raw_only"]

    st.title("运行状态与配置")
    st.caption("展示工程运行状态与关键配置，增强系统工程性与答辩可讲解性。")
    render_page_intro("用于展示系统关键输出文件、运行状态与配置路径，增强工程可解释性。")

    latest_structured_times = []
    for df in structured.values():
        if not df.empty and "_dt" in df.columns:
            value = df["_dt"].dropna().max()
            if not pd.isna(value):
                latest_structured_times.append(value)
    latest_structured = max(latest_structured_times) if latest_structured_times else pd.NaT
    latest_failed = failed_logs["_dt"].dropna().max() if not failed_logs.empty else pd.NaT
    latest_raw = raw_only["display_dt"].dropna().max() if not raw_only.empty else pd.NaT
    receiver_status = "近期活跃" if format_timestamp(latest_raw) != "暂无" else "暂无接收记录"

    render_compact_metric_row(
        [
            ("receiver 状态", receiver_status),
            ("最近一次结构化写入", format_timestamp(latest_structured)),
            ("最近一次失败日志写入", format_timestamp(latest_failed)),
            ("当前 fallback backend", DRAIN_BACKEND),
        ]
    )
    render_scrollable_path("当前项目根目录", str(Path(BASE_DIR)))

    st.markdown("**目录概览**")
    dir_df = pd.DataFrame(
        [
            {"目录": "项目根目录", "路径": str(Path(BASE_DIR))},
            {"目录": "数据目录", "路径": str(Path(DATA_DIR))},
            {"目录": "结构化目录", "路径": str(Path(STRUCTURED_DIR))},
            {"目录": "分析目录", "路径": str(Path(ANALYSIS_DIR))},
        ]
    )
    st.dataframe(dir_df, use_container_width=True, hide_index=True)

    st.markdown("**文件状态检查表**")
    st.dataframe(build_file_status_table(), use_container_width=True, hide_index=True)

    support_df = pd.DataFrame(
        {
            "支持项": ["logon", "file", "http", "email", "unknown_log_type", "parse_failed fallback"],
            "说明": ["登录登出日志解析", "文件操作日志解析", "HTTP 访问日志解析", "邮件日志解析", "未知类型进入 fallback", "解析失败进入 failed_to_parse + Drain"],
        }
    )
    st.markdown("**支持的日志类型与处理能力**")
    st.dataframe(support_df, use_container_width=True, hide_index=True)

    config_df = pd.DataFrame(
        [
            {"参数": "DRAIN_BACKEND", "值": DRAIN_BACKEND},
            {"参数": "DATA_DIR", "值": str(Path(DATA_DIR))},
            {"参数": "STRUCTURED_DIR", "值": str(Path(STRUCTURED_DIR))},
            {"参数": "ANALYSIS_DIR", "值": str(Path(ANALYSIS_DIR))},
            {"参数": "KNOWN_LOG_TYPES", "值": ", ".join(sorted(KNOWN_LOG_TYPES))},
        ]
    )
    st.markdown("**关键配置**")
    st.dataframe(config_df, use_container_width=True, hide_index=True)


def main() -> None:
    if "last_refresh_time" not in st.session_state:
        st.session_state["last_refresh_time"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    st.sidebar.title("导航")
    if st.sidebar.button("刷新数据"):
        st.cache_data.clear()
        st.session_state["last_refresh_time"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        st.rerun()
    st.sidebar.write(f"最后刷新时间：{st.session_state['last_refresh_time']}")
    page = st.sidebar.radio("页面", PAGE_OPTIONS)
    st.sidebar.markdown("---")
   

    snapshot = get_runtime_snapshot()

    if page == "系统总览":
        render_system_overview(snapshot)
    elif page == "原始日志接收":
        render_raw_logs_page(snapshot)
    elif page == "结构化结果展示":
        render_structured_results_page(snapshot)
    elif page == "解析失败与 Drain 聚类":
        render_failure_and_drain_page(snapshot)
    elif page == "日志类型明细":
        render_log_type_detail_page(snapshot)
    elif page == "运行状态与配置":
        render_runtime_status_page(snapshot)


if __name__ == "__main__":
    main()
