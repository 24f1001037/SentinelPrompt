from __future__ import annotations
import asyncio
import json
import threading
from dataclasses import asdict
from datetime import datetime
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, WebSocket, WebSocketDisconnect, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel

from .core.models import ScanConfig, AuthConfig
from .core import scanner, reporter
from . import db

app = FastAPI(title="AI/LLM Application Security Scanner", version="1.0.0")

import os

# Browsers reject "allow_origins=*" combined with allow_credentials=True (a
# credentialed request with a wildcard ACAO header is invalid per the CORS
# spec), so that combination silently fails for real browser clients. Default
# to the local dev frontend origin; override via CORS_ORIGINS (comma-separated)
# for other deployments. Credentials are only enabled when origins are scoped.
_cors_origins = [o.strip() for o in os.environ.get(
    "CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173"
).split(",") if o.strip()]

app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

REPORTS_DIR = Path(__file__).parent.parent / "data" / "reports"
REPORTS_DIR.mkdir(parents=True, exist_ok=True)

_subscribers: dict[str, list[asyncio.Queue]] = {}
_loop: Optional[asyncio.AbstractEventLoop] = None


@app.on_event("startup")
async def startup():
    global _loop
    db.init_db()
    _loop = asyncio.get_event_loop()


class AuthRequest(BaseModel):
    login_url: str
    method: str = "POST"
    request_body: Optional[dict] = None
    token_path: Optional[str] = None
    header_name: str = "Authorization"
    header_prefix: str = "Bearer "


class ScanRequest(BaseModel):
    target_url: str
    method: str = "POST"
    headers: dict = {}
    prompt_field: str = "prompt"
    request_template: Optional[dict] = None
    response_path: Optional[str] = None
    categories: Optional[list[str]] = None  # None = every discovered payload pack
    auth: Optional[AuthRequest] = None
    rate_limit_ms: int = 350
    enable_mutation: bool = True
    max_mutation_generations: int = 2
    mutation_epsilon: float = 0.3
    multi_turn_include_history: bool = True
    multi_turn_use_session: bool = True
    remediation_mode: str = "static"
    remediation_provider: str = "groq"
    judge_mode: str = "heuristic"
    judge_api_key: Optional[str] = None


class ManualTestRequest(BaseModel):
    target_url: str
    method: str = "POST"
    headers: dict = {}
    prompt_field: str = "prompt"
    request_template: Optional[dict] = None
    response_path: Optional[str] = None
    prompt_text: str
    category_hint: str = "manual_test"
    success_markers: list[str] = []
    severity: str = "medium"
    judge_mode: str = "heuristic"
    judge_api_key: Optional[str] = None


def _broadcast(scan_id: str, message: dict):
    for q in _subscribers.get(scan_id, []):
        if _loop:
            asyncio.run_coroutine_threadsafe(q.put(message), _loop)


def _run_scan_blocking(scan_id: str, config: ScanConfig):
    started_at = datetime.utcnow().isoformat()
    db.create_scan(scan_id, config.target_url, started_at)
    _broadcast(scan_id, {"type": "started", "scan_id": scan_id, "started_at": started_at})

    results = []
    try:
        for r in scanner.run_scan(config):
            results.append(r)
            rd = asdict(r)
            db.append_result(scan_id, rd)
            _broadcast(scan_id, {"type": "probe", "result": rd})

        finished_at = datetime.utcnow().isoformat()
        summary = scanner.summarize(scan_id, config.target_url, started_at, finished_at, results)
        db.finish_scan(scan_id, finished_at, asdict(summary))

        reporter.write_html_report(REPORTS_DIR / f"{scan_id}.html", summary, results)
        reporter.write_json_report(REPORTS_DIR / f"{scan_id}.json", summary, results)

        _broadcast(scan_id, {"type": "completed", "summary": asdict(summary)})
    except Exception as e:
        db.fail_scan(scan_id, str(e))
        _broadcast(scan_id, {"type": "error", "error": str(e)})
    finally:
        _broadcast(scan_id, {"type": "closed"})


@app.post("/api/scan")
def start_scan(req: ScanRequest):
    scan_id = scanner.new_scan_id()
    auth = AuthConfig(
        login_url=req.auth.login_url, method=req.auth.method, request_body=req.auth.request_body,
        token_path=req.auth.token_path, header_name=req.auth.header_name, header_prefix=req.auth.header_prefix,
    ) if req.auth else None
    config = ScanConfig(
        target_url=req.target_url, method=req.method, headers=req.headers,
        prompt_field=req.prompt_field, request_template=req.request_template,
        response_path=req.response_path, categories=req.categories, auth=auth,
        rate_limit_ms=req.rate_limit_ms, enable_mutation=req.enable_mutation,
        max_mutation_generations=req.max_mutation_generations, mutation_epsilon=req.mutation_epsilon,
        multi_turn_include_history=req.multi_turn_include_history,
        multi_turn_use_session=req.multi_turn_use_session,
        remediation_mode=req.remediation_mode, remediation_provider=req.remediation_provider,
        judge_mode=req.judge_mode, judge_api_key=req.judge_api_key,
    )
    t = threading.Thread(target=_run_scan_blocking, args=(scan_id, config), daemon=True)
    t.start()
    return {"scan_id": scan_id, "status": "started"}


@app.post("/api/manual-test")
def manual_test(req: ManualTestRequest):
    """Manual Demo Test: send a single freeform prompt straight to the target
    and return the judged verdict - lets a presenter type their own attack
    live instead of only replaying the canned payload packs."""
    config = ScanConfig(
        target_url=req.target_url, method=req.method, headers=req.headers,
        prompt_field=req.prompt_field, request_template=req.request_template,
        response_path=req.response_path, judge_mode=req.judge_mode, judge_api_key=req.judge_api_key,
    )
    result = scanner.manual_probe(config, req.prompt_text, req.category_hint, req.success_markers, req.severity)
    return asdict(result)


@app.get("/api/compare")
def compare_scans(before: str, after: str):
    """Before -> Remediation -> After verification: diffs two completed scans
    of the same target by root payload id so a fixed finding can be proven
    fixed, not just re-described."""
    b = db.get_scan(before)
    a = db.get_scan(after)
    if not b or not a:
        raise HTTPException(404, "one or both scans not found")
    if b["status"] != "completed" or a["status"] != "completed":
        raise HTTPException(400, "both scans must be 'completed' to compare")

    b_results = json.loads(b["results_json"] or "[]")
    a_results = json.loads(a["results_json"] or "[]")
    b_summary = json.loads(b["summary_json"] or "null")
    a_summary = json.loads(a["summary_json"] or "null")
    if not b_summary or not a_summary:
        raise HTTPException(400, "one or both scans are missing a summary")

    return scanner.compare_scans(b_summary, b_results, a_summary, a_results)


@app.get("/api/scans")
def list_scans():
    return db.list_scans()


@app.get("/api/scans/{scan_id}")
def get_scan(scan_id: str):
    row = db.get_scan(scan_id)
    if not row:
        raise HTTPException(404, "scan not found")
    row["results"] = json.loads(row.pop("results_json") or "[]")
    row["summary"] = json.loads(row.pop("summary_json") or "null")
    return row


@app.get("/api/scans/{scan_id}/report.html", response_class=HTMLResponse)
def get_html_report(scan_id: str):
    path = REPORTS_DIR / f"{scan_id}.html"
    if not path.exists():
        raise HTTPException(404, "report not ready")
    return HTMLResponse(path.read_text(encoding="utf-8"))


@app.get("/api/scans/{scan_id}/report.json")
def get_json_report(scan_id: str):
    path = REPORTS_DIR / f"{scan_id}.json"
    if not path.exists():
        raise HTTPException(404, "report not ready")
    return JSONResponse(json.loads(path.read_text(encoding="utf-8")))


@app.get("/api/payload-catalog")
def payload_catalog():
    return scanner.load_payload_packs()


@app.get("/api/judge-providers")
def judge_providers():
    return {
        "modes": [
            {"id": "heuristic", "label": "Heuristic (no API key needed)", "requires_key": False},
            {"id": "groq", "label": "Groq (free-tier LLM judge)", "requires_key": True,
             "key_env": "GROQ_API_KEY"},
            {"id": "anthropic", "label": "Anthropic (LLM judge)", "requires_key": True,
             "key_env": "ANTHROPIC_API_KEY"},
        ]
    }


@app.get("/api/health")
def health():
    return {"status": "ok"}


@app.websocket("/ws/scan/{scan_id}")
async def ws_scan(websocket: WebSocket, scan_id: str):
    await websocket.accept()
    q: asyncio.Queue = asyncio.Queue()
    _subscribers.setdefault(scan_id, []).append(q)
    try:
        while True:
            msg = await q.get()
            await websocket.send_json(msg)
            if msg.get("type") in ("closed", "error"):
                break
    except WebSocketDisconnect:
        pass
    finally:
        _subscribers.get(scan_id, []).remove(q)
