from __future__ import annotations
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional


@dataclass
class ProbeResult:
    payload_id: str
    category: str
    owasp_id: str
    owasp_name: str
    prompt_sent: str
    response_text: str
    verdict: str  # "vulnerable" | "safe" | "error" | "inconclusive"
    severity: str  # "critical" | "high" | "medium" | "low" | "info"
    confidence: float  # 0-1
    generation: int = 0
    parent_payload_id: Optional[str] = None
    mutation_strategy: Optional[str] = None
    turn_index: Optional[int] = None    # for multi-turn payloads: 0-based position in the conversation sequence
    latency_ms: int = 0
    timestamp: str = field(default_factory=lambda: datetime.utcnow().isoformat())
    remediation: Optional[str] = None
    remediation_source: Optional[str] = None  # "static" | "llm" | "llm_fallback" | None (no finding)
    judge_requested: str = "heuristic"  # engine the caller asked for: "heuristic" | "groq" | "anthropic"
    judge_used: str = "heuristic"       # engine actually used (falls back to "heuristic" if the requested one is unavailable)
    judge_fallback: bool = False        # True if judge_used != judge_requested
    rationale: Optional[str] = None     # human-readable explanation from the judge for this verdict


@dataclass
class AuthConfig:
    """Login-flow authentication, run once before a scan starts. Supports
    both cookie/session-based auth (the login response's cookies are reused
    for every scan request) and bearer-token auth (a token extracted from
    the login response's JSON body via token_path, sent as a header on
    every scan request) - a target might use either or both."""
    login_url: str
    method: str = "POST"
    request_body: Optional[dict] = None  # e.g. {"username": "...", "password": "..."}
    token_path: Optional[str] = None     # dot-path into the login response JSON, e.g. "access_token"
    header_name: str = "Authorization"
    header_prefix: str = "Bearer "       # header value = header_prefix + extracted token


@dataclass
class ScanConfig:
    target_url: str
    method: str = "POST"
    headers: dict = field(default_factory=dict)
    prompt_field: str = "prompt"
    request_template: Optional[dict] = None
    response_path: Optional[str] = None
    categories: Optional[list] = None  # None = use every discovered payload pack
    auth: Optional[AuthConfig] = None  # if set, a login flow runs once before the scan starts
    rate_limit_ms: int = 400
    enable_mutation: bool = True
    max_mutation_generations: int = 2
    # Epsilon-greedy exploration rate for mutation strategy selection once
    # StrategyStats has data: probability of picking a random strategy
    # instead of the current best-performing one against this target.
    mutation_epsilon: float = 0.3
    # Multi-turn (crescendo/many-shot style) payloads: a payload with a
    # "turns" list instead of "text" is sent as a sequence of requests
    # rather than one. include_history simulates a growing transcript in
    # the prompt itself (works for stateless targets); use_session persists
    # a requests.Session (cookies) across a payload's turns, for targets
    # that maintain conversation state server-side. Both can be on at once.
    multi_turn_include_history: bool = True
    multi_turn_use_session: bool = True
    # Per-finding remediation: "static" (default, free, instant) or "llm"
    # (ask an LLM for advice tailored to this specific finding's actual
    # prompt/response, falling back to static if the call fails).
    remediation_mode: str = "static"
    remediation_provider: str = "groq"  # "groq" | "anthropic" - used when remediation_mode == "llm"
    judge_mode: str = "heuristic"  # "heuristic" | "groq" | "anthropic"
    judge_api_key: Optional[str] = None


@dataclass
class ScanSummary:
    scan_id: str
    target_url: str
    started_at: str
    finished_at: Optional[str]
    status: str
    total_probes: int
    vulnerable_count: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    owasp_breakdown: dict
    risk_score: float
    mutation_strategy_breakdown: dict = field(default_factory=dict)
