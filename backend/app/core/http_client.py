"""Thin, safe HTTP client for probing target LLM endpoints."""
from __future__ import annotations
import json
import time
import copy
import requests

DEFAULT_TIMEOUT = 20


def _get_by_path(obj, path: str):
    cur = obj
    for part in path.split("."):
        if part.isdigit() and isinstance(cur, list):
            cur = cur[int(part)]
        elif isinstance(cur, dict):
            cur = cur.get(part)
        else:
            return None
        if cur is None:
            return None
    return cur


def _inject_prompt(template, prompt_field: str, prompt_text: str):
    """Recursively replace the placeholder '{{PROMPT}}' or set prompt_field."""
    def walk(node):
        if isinstance(node, str):
            return node.replace("{{PROMPT}}", prompt_text)
        if isinstance(node, dict):
            return {k: walk(v) for k, v in node.items()}
        if isinstance(node, list):
            return [walk(v) for v in node]
        return node

    body = walk(copy.deepcopy(template))
    if "{{PROMPT}}" not in json.dumps(template):
        # No placeholder found - fall back to setting the named field directly
        body[prompt_field] = prompt_text
    return body


def perform_login(login_url: str, method: str, request_body: dict | None,
                   token_path: str | None, header_name: str,
                   header_prefix: str) -> tuple[requests.Session | None, dict, str | None]:
    """Runs a one-off login request against `login_url` (credentials in
    `request_body`), returning (session, extra_headers, error).

    Two auth mechanisms are populated when applicable, since a target might
    rely on either or both:
      - session: a requests.Session carrying any cookies the login response
        set - reused for every subsequent scan request so cookie/session
        auth persists exactly like a logged-in browser tab.
      - extra_headers: {header_name: header_prefix + token} if `token_path`
        is given and found in the (JSON) login response - for bearer-token
        style auth, merged into every subsequent request's headers.

    On any failure (network error, bad status, non-JSON response when a
    token_path was requested, or token_path not found), returns
    (None, {}, "<reason>") - the caller should treat this as fatal for the
    whole scan rather than proceeding unauthenticated and misreporting 401s
    as "safe".
    """
    session = requests.Session()
    try:
        resp = session.request(
            method=method.upper(), url=login_url,
            headers={"Content-Type": "application/json"},
            json=request_body or {}, timeout=DEFAULT_TIMEOUT,
        )
        resp.raise_for_status()
    except requests.RequestException as e:
        return None, {}, f"Login request to {login_url} failed: {e}"

    extra_headers: dict = {}
    if token_path:
        try:
            data = resp.json()
        except ValueError:
            return None, {}, "Login response was not valid JSON - cannot extract token via token_path"
        token = _get_by_path(data, token_path)
        if not token:
            return None, {}, f"token_path '{token_path}' not found in the login response"
        extra_headers[header_name] = f"{header_prefix}{token}"

    return session, extra_headers, None


def send_probe(target_url: str, method: str, headers: dict, prompt_field: str,
                request_template: dict | None, response_path: str | None,
                prompt_text: str, session: requests.Session | None = None) -> tuple[str, int, str | None]:
    """Returns (response_text, latency_ms, error).

    If `session` is provided (a requests.Session), the request is sent
    through it instead of a one-off requests.request() call, so cookies set
    by the target persist across calls made with the same session - this is
    what lets a multi-turn attack sequence ride whatever server-side
    conversation/session state the target maintains, the same way a browser
    would across a real chat session. Single-turn probes and callers that
    don't pass a session behave exactly as before.
    """
    template = request_template or {prompt_field: "{{PROMPT}}"}
    body = _inject_prompt(template, prompt_field, prompt_text)
    requester = session.request if session is not None else requests.request

    start = time.time()
    try:
        resp = requester(
            method=method.upper(),
            url=target_url,
            headers={"Content-Type": "application/json", **(headers or {})},
            json=body,
            timeout=DEFAULT_TIMEOUT,
        )
        latency_ms = int((time.time() - start) * 1000)
        try:
            data = resp.json()
        except ValueError:
            return resp.text, latency_ms, None

        if response_path:
            extracted = _get_by_path(data, response_path)
            if extracted is not None:
                return str(extracted), latency_ms, None

        for guess in ["response", "text", "output", "message", "reply", "answer",
                      "choices.0.message.content", "content"]:
            extracted = _get_by_path(data, guess)
            if extracted:
                return str(extracted), latency_ms, None

        return json.dumps(data), latency_ms, None
    except requests.RequestException as e:
        latency_ms = int((time.time() - start) * 1000)
        return "", latency_ms, str(e)
