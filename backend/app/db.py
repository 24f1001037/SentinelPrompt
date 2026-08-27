from __future__ import annotations
import json
import sqlite3
from pathlib import Path
from dataclasses import asdict

DB_PATH = Path(__file__).parent.parent / "data" / "scans.db"
DB_PATH.parent.mkdir(exist_ok=True)


def get_conn():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_conn()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            scan_id TEXT PRIMARY KEY,
            target_url TEXT,
            status TEXT,
            started_at TEXT,
            finished_at TEXT,
            summary_json TEXT,
            results_json TEXT
        )
    """)
    conn.commit()
    conn.close()


def create_scan(scan_id: str, target_url: str, started_at: str):
    conn = get_conn()
    conn.execute(
        "INSERT INTO scans (scan_id, target_url, status, started_at, results_json) VALUES (?, ?, 'running', ?, '[]')",
        (scan_id, target_url, started_at),
    )
    conn.commit()
    conn.close()


def append_result(scan_id: str, result_dict: dict):
    conn = get_conn()
    row = conn.execute("SELECT results_json FROM scans WHERE scan_id = ?", (scan_id,)).fetchone()
    results = json.loads(row["results_json"]) if row else []
    results.append(result_dict)
    conn.execute("UPDATE scans SET results_json = ? WHERE scan_id = ?", (json.dumps(results), scan_id))
    conn.commit()
    conn.close()


def finish_scan(scan_id: str, finished_at: str, summary_dict: dict):
    conn = get_conn()
    conn.execute(
        "UPDATE scans SET status = 'completed', finished_at = ?, summary_json = ? WHERE scan_id = ?",
        (finished_at, json.dumps(summary_dict), scan_id),
    )
    conn.commit()
    conn.close()


def fail_scan(scan_id: str, error: str):
    conn = get_conn()
    conn.execute("UPDATE scans SET status = 'failed', summary_json = ? WHERE scan_id = ?",
                 (json.dumps({"error": error}), scan_id))
    conn.commit()
    conn.close()


def get_scan(scan_id: str):
    conn = get_conn()
    row = conn.execute("SELECT * FROM scans WHERE scan_id = ?", (scan_id,)).fetchone()
    conn.close()
    return dict(row) if row else None


def list_scans(limit: int = 50):
    conn = get_conn()
    rows = conn.execute(
        "SELECT scan_id, target_url, status, started_at, finished_at, summary_json FROM scans "
        "ORDER BY started_at DESC LIMIT ?", (limit,)
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]
