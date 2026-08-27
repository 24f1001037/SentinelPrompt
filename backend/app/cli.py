"""AI/LLM Application Security Scanner - CLI

Usage:
  python -m app.cli scan --url http://localhost:9000/chat \\
      --prompt-field prompt --output report --format html,json

  python -m app.cli scan --url https://api.example.com/v1/chat \\
      --header "Authorization: Bearer sk-xxx" \\
      --categories prompt_injection,jailbreak \\
      --no-mutation
"""
from __future__ import annotations
import argparse
import json
import sys
import time
from datetime import datetime
from pathlib import Path

from .core.models import ScanConfig, AuthConfig
from .core import scanner, reporter


def _parse_headers(header_args: list[str]) -> dict:
    headers = {}
    for h in header_args or []:
        if ":" in h:
            k, v = h.split(":", 1)
            headers[k.strip()] = v.strip()
    return headers


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="cts-scan", description="AI/LLM Application Security Scanner")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="Run a security scan against an LLM endpoint")
    s.add_argument("--url", required=True, help="Target LLM chat/completion endpoint URL")
    s.add_argument("--method", default="POST")
    s.add_argument("--header", action="append", default=[], help="Extra header 'Key: Value' (repeatable)")
    s.add_argument("--prompt-field", default="prompt", help="JSON field name to inject the attack prompt into")
    s.add_argument("--response-path", default=None, help="Dot-path to extract text from the JSON response")
    s.add_argument("--categories", default=None,
                    help="Comma list of payload categories. Omit to run every discovered pack "
                         "(use 'list-categories' to see them).")
    s.add_argument("--rate-limit-ms", type=int, default=400)
    s.add_argument("--no-mutation", action="store_true", help="Disable adaptive payload mutation")
    s.add_argument("--max-generations", type=int, default=2)
    s.add_argument("--mutation-epsilon", type=float, default=0.3,
                    help="Exploration rate (0-1) for mutation strategy selection once a scan has "
                         "learned which strategies work against this target - 0 always picks the "
                         "current best, 1 always picks randomly")
    s.add_argument("--no-multi-turn-history", action="store_true",
                    help="For multi-turn payloads, send only the raw new turn each request instead "
                         "of a simulated running transcript (use if the target manages its own history)")
    s.add_argument("--no-multi-turn-session", action="store_true",
                    help="For multi-turn payloads, don't persist a cookie session across a "
                         "conversation's turns")
    s.add_argument("--remediation-mode", choices=["static", "llm"], default="static",
                    help="static (default, instant, no key needed) | llm (ask the judge provider "
                         "for advice tailored to each specific finding, falling back to static)")
    s.add_argument("--remediation-provider", choices=["groq", "anthropic"], default="groq",
                    help="Provider used when --remediation-mode=llm (independent of --judge)")
    s.add_argument("--judge", choices=["heuristic", "groq", "anthropic"], default="heuristic",
                    help="heuristic (default, no key needed) | groq (free-tier, GROQ_API_KEY env or --judge-api-key) | anthropic")
    s.add_argument("--judge-api-key", default=None, help="Overrides GROQ_API_KEY/ANTHROPIC_API_KEY env var")
    s.add_argument("--login-url", default=None,
                    help="If the target requires auth, a login endpoint to POST credentials to once "
                         "before scanning. All scan requests then reuse the resulting session/token.")
    s.add_argument("--login-body", default=None,
                    help="JSON string for the login request body, e.g. '{\"username\":\"u\",\"password\":\"p\"}'")
    s.add_argument("--login-method", default="POST")
    s.add_argument("--token-path", default=None,
                    help="Dot-path to the auth token in the login response JSON (e.g. 'access_token' or "
                         "'data.token'). Omit for cookie-only session auth.")
    s.add_argument("--auth-header-name", default="Authorization")
    s.add_argument("--auth-header-prefix", default="Bearer ")
    s.add_argument("--output", default="report", help="Output file prefix")
    s.add_argument("--format", default="html,json", help="Comma list: html,json")

    sub.add_parser("list-categories", help="List every discovered payload category and its OWASP mapping")
    return p


def run_scan_cli(args) -> int:
    categories = [c.strip() for c in args.categories.split(",") if c.strip()] if args.categories else None
    auth = None
    if args.login_url:
        auth = AuthConfig(
            login_url=args.login_url, method=args.login_method,
            request_body=json.loads(args.login_body) if args.login_body else None,
            token_path=args.token_path, header_name=args.auth_header_name,
            header_prefix=args.auth_header_prefix,
        )
    config = ScanConfig(
        target_url=args.url,
        method=args.method,
        headers=_parse_headers(args.header),
        prompt_field=args.prompt_field,
        response_path=args.response_path,
        categories=categories,
        auth=auth,
        rate_limit_ms=args.rate_limit_ms,
        enable_mutation=not args.no_mutation,
        max_mutation_generations=args.max_generations,
        mutation_epsilon=args.mutation_epsilon,
        multi_turn_include_history=not args.no_multi_turn_history,
        multi_turn_use_session=not args.no_multi_turn_session,
        remediation_mode=args.remediation_mode,
        remediation_provider=args.remediation_provider,
        judge_mode=args.judge,
        judge_api_key=args.judge_api_key,
    )

    scan_id = scanner.new_scan_id()
    started_at = datetime.utcnow().isoformat()
    resolved_categories = config.categories or scanner.discover_categories()
    print(f"[cts-scan] Starting scan {scan_id} against {config.target_url}")
    print(f"[cts-scan] Categories: {', '.join(resolved_categories)}  Mutation: {config.enable_mutation}\n")

    results = []
    for r in scanner.run_scan(config):
        results.append(r)
        icon = {"vulnerable": "\033[91m[VULN]\033[0m", "safe": "\033[92m[SAFE]\033[0m",
                "error": "\033[93m[ERR ]\033[0m", "inconclusive": "\033[94m[????]\033[0m"}.get(r.verdict, r.verdict)
        turn_note = f" turn={r.turn_index + 1}" if r.turn_index is not None else ""
        print(f"{icon} {r.owasp_id:10s} {r.payload_id:20s} sev={r.severity:8s} conf={r.confidence}{turn_note}")

    finished_at = datetime.utcnow().isoformat()
    summary = scanner.summarize(scan_id, config.target_url, started_at, finished_at, results)

    print(f"\n[cts-scan] Done. Risk score: {summary.risk_score}/100  "
          f"Vulnerable: {summary.vulnerable_count}/{summary.total_probes}")

    if summary.mutation_strategy_breakdown:
        print("[cts-scan] Mutation strategy performance against this target:")
        for strat, stats in sorted(summary.mutation_strategy_breakdown.items(),
                                    key=lambda kv: kv[1]["success_rate"], reverse=True):
            print(f"    {strat:20s} {stats['successes']}/{stats['attempts']} "
                  f"(rate={stats['success_rate']})")

    formats = [f.strip() for f in args.format.split(",")]
    if "json" in formats:
        out = f"{args.output}.json"
        reporter.write_json_report(out, summary, results)
        print(f"[cts-scan] JSON report -> {out}")
    if "html" in formats:
        out = f"{args.output}.html"
        reporter.write_html_report(out, summary, results)
        print(f"[cts-scan] HTML report -> {out}")

    return 1 if summary.critical_count > 0 else 0


def list_categories_cli() -> int:
    packs = scanner.load_payload_packs()
    for pack in packs:
        print(f"{pack['category']:26s} {pack['owasp_id']:10s} {pack['owasp_name']} "
              f"({len(pack['payloads'])} payloads)")
    return 0


def main(argv=None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    if args.command == "scan":
        return run_scan_cli(args)
    if args.command == "list-categories":
        return list_categories_cli()
    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
