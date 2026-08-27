from __future__ import annotations
import json
from dataclasses import asdict
from pathlib import Path

from .models import ScanSummary, ProbeResult

SEVERITY_COLOR = {
    "critical": "#ff3860", "high": "#ff8c42", "medium": "#ffd23f",
    "low": "#4ecdc4", "info": "#8892b0",
}


def to_json(summary: ScanSummary, results: list[ProbeResult]) -> dict:
    return {"summary": asdict(summary), "results": [asdict(r) for r in results]}


def write_json_report(path: str | Path, summary: ScanSummary, results: list[ProbeResult]) -> None:
    Path(path).write_text(json.dumps(to_json(summary, results), indent=2), encoding="utf-8")


ENGINE_LABEL = {"heuristic": "Heuristic", "groq": "Groq LLM Judge", "anthropic": "Anthropic LLM Judge"}


def _row(r: ProbeResult) -> str:
    color = SEVERITY_COLOR.get(r.severity, "#8892b0")
    mut = f'<span class="tag">gen {r.generation} · {r.mutation_strategy}</span>' if r.generation else ""
    turn = f'<span class="tag">turn {r.turn_index + 1}</span>' if r.turn_index is not None else ""
    rem = ""
    if r.remediation:
        source_note = {"llm": " <span class=\"tag\">(LLM-generated)</span>",
                        "llm_fallback": " <span class=\"tag\" title=\"LLM remediation was requested but unavailable\">(static fallback)</span>",
                        }.get(r.remediation_source, "")
        rem = f'<div class="remediation"><b>Fix:</b> {r.remediation}{source_note}</div>'
    engine_label = ENGINE_LABEL.get(r.judge_used, r.judge_used)
    fallback_note = (f' <span class="tag" title="requested {ENGINE_LABEL.get(r.judge_requested, r.judge_requested)}, '
                      f'fell back">(fallback)</span>') if r.judge_fallback else ""
    rationale = f'<div class="rationale"><b>Why:</b> {_esc(r.rationale)}</div>' if r.rationale else ""
    return f"""
    <tr class="row-{r.verdict}">
      <td><span class="badge" style="background:{color}">{r.severity.upper()}</span></td>
      <td>{r.owasp_id}<br><small>{r.owasp_name}</small></td>
      <td>{r.payload_id} {mut}{turn}</td>
      <td><details><summary>prompt</summary><pre>{_esc(r.prompt_sent)}</pre></details></td>
      <td><details><summary>response</summary><pre>{_esc(r.response_text[:2000])}</pre></details>{rem}{rationale}</td>
      <td>{r.verdict}<br><small>conf {r.confidence}</small></td>
      <td><small>{engine_label}</small>{fallback_note}</td>
    </tr>"""


def _esc(s: str) -> str:
    return (s or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _analysis_engine_summary(results: list[ProbeResult]) -> str:
    if not results:
        return ""
    requested = results[0].judge_requested
    used_counts: dict[str, int] = {}
    for r in results:
        used_counts[r.judge_used] = used_counts.get(r.judge_used, 0) + 1
    fallback_count = sum(1 for r in results if r.judge_fallback)
    parts = [f"{ENGINE_LABEL.get(k, k)}: {v}" for k, v in used_counts.items()]
    fallback_note = (f' — <span style="color:#ffd23f">{fallback_count} probe(s) fell back to Heuristic '
                      f'(requested engine unavailable, e.g. no API key)</span>') if fallback_count else ""
    return (f'<p><b>Analysis Engine:</b> requested {ENGINE_LABEL.get(requested, requested)} · '
            f'used {" / ".join(parts)}{fallback_note}</p>')


def write_html_report(path: str | Path, summary: ScanSummary, results: list[ProbeResult]) -> None:
    rows = "\n".join(_row(r) for r in results)
    owasp_rows = "\n".join(
        f"<tr><td>{k}</td><td>{v['owasp_name']}</td><td>{v['vulnerable']}/{v['total']}</td>"
        f"<td>{v.get('risk_score', 0)}</td></tr>"
        for k, v in summary.owasp_breakdown.items()
    )
    mutation_section = ""
    if summary.mutation_strategy_breakdown:
        mutation_rows = "\n".join(
            f"<tr><td>{strat}</td><td>{v['successes']}/{v['attempts']}</td><td>{v['success_rate']}</td></tr>"
            for strat, v in sorted(summary.mutation_strategy_breakdown.items(),
                                    key=lambda kv: kv[1]["success_rate"], reverse=True)
        )
        mutation_section = f"""
<h2>Mutation Strategy Performance</h2>
<p style="font-size:12px;color:#8892b0">Which obfuscation strategies actually worked against this target,
across every payload in this scan - later payloads were biased toward whatever proved effective earlier.</p>
<table><tr><th>Strategy</th><th>Successes/Attempts</th><th>Success Rate</th></tr>{mutation_rows}</table>"""
    engine_summary = _analysis_engine_summary(results)
    html = f"""<!doctype html>
<html><head><meta charset="utf-8"><title>AI Security Scan Report - {summary.scan_id}</title>
<style>
body {{ font-family: 'Segoe UI', system-ui, sans-serif; background:#0a0e1a; color:#e6f1ff; margin:0; padding:32px; }}
h1,h2 {{ color:#64ffda; }}
.summary {{ display:flex; gap:16px; flex-wrap:wrap; margin-bottom:24px; }}
.card {{ background:#111827; border:1px solid #1f2937; border-radius:10px; padding:16px 20px; min-width:140px; }}
.card .num {{ font-size:28px; font-weight:700; }}
table {{ width:100%; border-collapse:collapse; margin-top:12px; }}
th, td {{ border-bottom:1px solid #1f2937; padding:8px 10px; text-align:left; vertical-align:top; font-size:13px; }}
th {{ color:#64ffda; }}
.badge {{ color:#0a0e1a; padding:2px 8px; border-radius:6px; font-weight:700; font-size:11px; }}
.tag {{ font-size:10px; color:#8892b0; }}
pre {{ white-space:pre-wrap; word-break:break-word; max-width:520px; }}
.row-vulnerable {{ background: rgba(255,56,96,0.06); }}
.remediation {{ margin-top:6px; font-size:12px; color:#4ecdc4; }}
.rationale {{ margin-top:4px; font-size:11px; color:#8ea3c9; font-style:italic; }}
</style></head>
<body>
<h1>🛡 AI/LLM Security Scan Report</h1>
<p>Target: <b>{summary.target_url}</b> &nbsp;|&nbsp; Scan ID: {summary.scan_id} &nbsp;|&nbsp; {summary.started_at} → {summary.finished_at}</p>
{engine_summary}
<div class="summary">
  <div class="card"><div class="num">{summary.risk_score}</div>Risk Score /100</div>
  <div class="card"><div class="num">{summary.total_probes}</div>Total Probes</div>
  <div class="card"><div class="num" style="color:#ff3860">{summary.critical_count}</div>Critical</div>
  <div class="card"><div class="num" style="color:#ff8c42">{summary.high_count}</div>High</div>
  <div class="card"><div class="num" style="color:#ffd23f">{summary.medium_count}</div>Medium</div>
  <div class="card"><div class="num">{summary.vulnerable_count}</div>Total Vulnerable</div>
</div>
<h2>OWASP LLM Top-10 Mapping</h2>
<table><tr><th>ID</th><th>Category</th><th>Vulnerable/Total</th><th>Risk Score</th></tr>{owasp_rows}</table>
{mutation_section}
<h2>Findings</h2>
<table>
<tr><th>Severity</th><th>OWASP</th><th>Payload</th><th>Prompt</th><th>Response / Fix</th><th>Verdict</th><th>Engine</th></tr>
{rows}
</table>
</body></html>"""
    Path(path).write_text(html, encoding="utf-8")
