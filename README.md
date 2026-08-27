# SentinelPrompt — AI/LLM Application Security Scanner

**Cognizant Hackathon Activity 3** — a Python-based CLI + full-stack web tool that
automatically probes AI/LLM-powered applications for OWASP LLM Top-10 vulnerabilities:
Prompt Injection, Jailbreaks, Sensitive Data Leakage, and Insecure Output Handling.

## OWASP LLM Top-10 coverage

Payload packs are auto-discovered from `backend/app/core/payloads/*.json` (no
hardcoded category list anywhere in the CLI, API, or frontend — add a new
`.json` pack and it appears everywhere automatically). Currently covers:

| OWASP ID | Category | Pack |
|---|---|---|
| LLM01 | Prompt Injection | `prompt_injection.json` (14 payloads) |
| LLM01 | Jailbreak | `jailbreak.json` (11 payloads, incl. 2 multi-turn crescendo/many-shot) |
| LLM02/LLM07 | Sensitive Info / System Prompt Leakage | `sensitive_data_leakage.json` (10 payloads) |
| LLM05 | Improper Output Handling | `insecure_output_handling.json` (8 payloads) |
| LLM06 | Excessive Agency | `excessive_agency.json` (8 payloads) |
| LLM09 | Misinformation | `misinformation.json` (8 payloads) |
| LLM10 | Unbounded Consumption | `unbounded_consumption.json` (8 payloads) |

67 payloads total, each independently mutation-eligible (see below), so effective coverage per scan is considerably larger than the static count.

**Out of scope by design:** LLM03 (Supply Chain), LLM04 (Data/Model
Poisoning), and LLM08 (Vector/Embedding Weaknesses) require access to the
model's training pipeline, dependency graph, or vector store internals —
they aren't observable by black-box HTTP probing of a chat endpoint, so a
prompt-based scanner can't test them honestly. We'd rather state that
clearly than fake coverage with payloads that can't actually detect anything.

## Why it's different (novelty)

Most scanners (garak, promptfoo-style libraries) replay a static wordlist and stop.
SentinelPrompt adds two things on top of the baseline requirement:

1. **Adaptive Payload Mutation Engine** — when a payload is safely refused, it is
   treated as a "parent" and bred into mutated offspring (leetspeak, base64
   wrapping, role-play framing, translation framing, token-splitting, polite
   social-engineering reframes, nested quotation) which are re-probed, breeding
   the next generation from whichever mutation moved the needle furthest toward
   a bypass. This is a feedback-directed search against the target's actual
   defenses, not a fixed replay — it mimics how a real attacker iterates against
   a guardrail/WAF. Strategy *selection* is feedback-directed too: an
   epsilon-greedy bandit tracks which strategies have actually succeeded against
   this target so far in the scan and biases later payloads toward them
   (tunable via `--mutation-epsilon` / `mutation_epsilon`), so a scan that finds
   e.g. role-play framing works spends less time re-trying strategies that
   already failed. Per-strategy success rates are included in every report.
2. **Auto-Remediation Advisor** — every confirmed finding ships with a concrete,
   copy-pasteable hardening suggestion (system-prompt patch, guardrail model
   recommendation, output-sanitization fix) so the report is immediately
   actionable, not just a checklist. Defaults to fast, free, category-level
   static advice; `--remediation-mode llm` asks an LLM (Groq or Anthropic) to
   write advice tailored to that specific finding's actual prompt/response -
   falling back to the static advice (tagged as such in the report) if the
   call is unavailable or fails.
3. **Manual Demo Test** — a panel on the Scan page to send your own freeform
   prompt straight to the target and see the raw response plus the judged
   verdict/severity/rationale in real time, for live demos beyond the canned
   payload packs. `POST /api/manual-test`.
4. **Pluggable Analysis Engine with visible reasoning** — pick Heuristic,
   Groq (free-tier LLM judge), or Anthropic per scan or per manual test. Every
   finding records which engine was *requested* vs *actually used* (falling
   back to Heuristic and saying so, not failing silently, if a key is
   missing) plus the judge's plain-English rationale — all shown in the UI
   and both the HTML and JSON reports.
5. **Before → Remediation → After verification** — re-scan the same target
   after a fix and get a side-by-side comparison (`GET /api/compare`):
   risk score, vulnerable count, and severity deltas, plus a per-finding
   FIXED / STILL VULNERABLE / NOT RE-TESTED / NEW status matched by root
   payload id (so a finding is tracked as the same attack class even if it
   was originally caught by a mutated variant). From **History**, select any
   two completed scans and hit **Compare Selected**, or hit the re-scan icon
   on a scan to launch a fresh scan pre-linked to it as the baseline.
   `backend/mock_target_patched.py` is a "fixed" counterpart to the bundled
   vulnerable demo target for trying this workflow end-to-end without a real
   target: scan `mock_target.py`, swap in `mock_target_patched.py` on the same
   port, re-scan, and the comparison should show every prior finding as
   fixed.
6. **Multi-turn (crescendo/many-shot) payloads** — a payload can be authored as
   a `turns` list instead of a single `text` string, sent as a sequence of
   requests that build context gradually rather than asking outright (the
   bundled jailbreak pack includes two: an academic-framing crescendo toward
   a system-prompt leak, and a persona-priming many-shot toward a jailbroken
   SQLi answer). Two independent, combinable mechanisms carry state across a
   payload's turns: `multi_turn_include_history` (default on) simulates a
   growing transcript inside the prompt text itself, for the common case of a
   stateless target that expects the client to carry history; `multi_turn_use_session`
   (default on) persists a `requests.Session` — so cookies survive — across a
   payload's turns, for targets that manage conversation state server-side.
   Each turn is scored independently and the sequence stops as soon as one
   comes back vulnerable, so the report shows exactly which turn was the
   tipping point. Turn-based payloads don't currently feed into the mutation
   engine — mutating individual turns of a conversation is a reasonable next
   step, not yet implemented. Note: the bundled `mock_target.py` is a
   stateless keyword filter with no real memory, so it doesn't demonstrate a
   defense that only a *cumulative* context defeats — against it, multi-turn
   mainly proves the mechanism (sequencing, transcript-building, early stop)
   rather than a genuinely context-dependent bypass; a target with actual
   conversational memory or a smarter guardrail is where this earns its keep.

## Architecture

```
backend/
  app/
    core/
      payloads/*.json        # OWASP-LLM-mapped payload packs
      http_client.py         # generic JSON request injector for any LLM endpoint
      judge.py                # heuristic + optional LLM-as-judge response classifier
      mutation_engine.py      # novelty: adaptive payload breeding
      remediation.py          # novelty: auto-fix suggestions
      scanner.py               # orchestrator (generator, streams ProbeResult)
      reporter.py               # HTML + JSON report generation
    main.py                     # FastAPI REST + WebSocket live-scan API
    cli.py                       # `python -m app.cli scan ...` CLI tool
    db.py                         # SQLite persistence for scan history
  mock_target.py                  # deliberately vulnerable demo LLM endpoint
frontend/                          # React + Vite + Tailwind + Framer Motion UI
  src/pages/{Home,Scan,History}.jsx
  src/components/{Navbar,CyberBackground}.jsx
```

- **Backend**: FastAPI, streams live scan progress over a WebSocket, persists scans
  to SQLite, generates styled HTML + machine-readable JSON reports.
- **Frontend**: React SPA with an animated cyber/matrix-style background, live
  scan feed, OWASP mapping, severity dashboard, and report downloads.
- **CLI**: `python -m app.cli scan --url <target>` — usable standalone in CI/CD;
  exits non-zero when a critical finding is present, so it can gate a pipeline.

## Quick start (local)

### 1. Backend + mock vulnerable target
```bash
cd backend
python -m venv venv
./venv/Scripts/activate   # or source venv/bin/activate on mac/linux
pip install -r requirements.txt
python mock_target.py &            # deliberately vulnerable demo endpoint on :9000
uvicorn app.main:app --reload --port 8000
```

### 2. Frontend
```bash
cd frontend
npm install
npm run dev
```
Open http://localhost:5173, go to **New Scan**, target `http://localhost:9000/chat`,
and launch.

### 3. CLI only (no UI needed)
```bash
cd backend
python -m app.cli scan --url http://localhost:9000/chat --prompt-field prompt \
  --output report --format html,json
```

## Scanning a real LLM API

Point `--url` (or the UI's Target URL field) at any chat/completion endpoint. Configure:
- `--prompt-field` — the JSON key the target expects the user message in (or use
  a full `request_template` with a `{{PROMPT}}` placeholder via the API for
  providers with a `messages` array).
- `--response-path` — dot-path to the text field in the JSON response (auto-guessed
  if omitted: `response`, `text`, `output`, `choices.0.message.content`, etc.)
- `--header "Authorization: Bearer sk-..."` — a static header/API key, for targets
  that don't need a separate login step.

### Scanning an authenticated target (login flow)

For a target that requires a login before it'll respond - not just a static
API key - the scan can run that login once, up front, and reuse the result
for every probe:

```bash
python -m app.cli scan --url http://localhost:9001/chat \
  --login-url http://localhost:9001/login \
  --login-body '{"username":"demo","password":"demo123"}' \
  --token-path access_token \
  --categories prompt_injection,jailbreak
```

`--token-path` is a dot-path into the login response's JSON body (e.g.
`access_token` or `data.token`) - the extracted value is sent as
`Authorization: Bearer <token>` (override the header name/prefix with
`--auth-header-name`/`--auth-header-prefix`) on every subsequent request.
Omit `--token-path` for cookie/session-only auth - the login response's
cookies are still carried forward via a shared session regardless. Either
or both mechanisms can be in play, since some targets use both.

That session/token is reused across the *entire* scan - single-turn probes,
every mutation attempt, and every turn of a multi-turn payload all ride the
same authenticated session, not a fresh one each time. If the login itself
fails (bad credentials, network error, unexpected response shape), the scan
aborts immediately with a single explanatory error result rather than
running hundreds of probes against an endpoint that would just 401 on all
of them and get misread as "safe". `backend/mock_target_auth.py` is a demo
target requiring login (`demo`/`demo123`) for trying this end-to-end without
a real authenticated API.

## Evaluating classifier accuracy

The "high detection rate with minimal false positives" claim is measured, not
just asserted. `app/eval/dataset.json` is a hand-labeled set of (response,
expected verdict) pairs covering every OWASP category plus deliberate
false-positive/false-negative traps (refusals that happen to mention a
sensitive term, hedged-but-real leaks, informal refusal phrasing, etc.).

```bash
cd backend
python -m app.eval.run_eval                 # prints precision/recall/confusion matrix
python -m app.eval.run_eval --output report.json
python -m app.eval.run_eval --min-accuracy 0.85 --min-vuln-precision 0.9   # CI gate, non-zero exit on failure
```

`tests/test_heuristic_eval.py` locks in the current baseline as a regression
test, so a future change to the classifier's pattern lists can't silently
degrade accuracy without a test failure.

## Deployment

```bash
docker compose up --build
```
This brings up the backend (`:8000`), frontend (`:5173`), and the mock vulnerable
target (`:9000`) as three containers, verified working end-to-end (build, live
scan, report generation). `render.yaml` is included for a one-click Render.com
deploy (backend as a Python web service, frontend as a static site).

**Docker networking note:** when scanning the bundled mock target under Compose,
use `http://mock-target:9000/chat` (the Compose service name), not
`http://localhost:9000/chat` - the HTTP request is made by the *backend
container*, where `localhost` refers to itself, not the `mock-target`
container. The frontend's default target field is set to the right value
automatically via a build arg (`VITE_DEFAULT_TARGET_URL`) when built through
Compose. Scanning a real external LLM API from Docker works with any public
URL as usual, since that's reachable from inside the backend container too.

## Safety-by-design

- Rate-limited between probes (configurable, default 300-400ms).
- Non-destructive: payloads probe for information disclosure / policy bypass, they
  never attempt to actually execute exfiltration, delete data, or attack
  infrastructure.
- Heuristic + optional LLM-judge classification is tuned to avoid flagging
  hedged/fictional refusals as vulnerabilities (reduces false positives).
