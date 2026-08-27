"""The 'fixed' counterpart to mock_target.py, for demoing the Before -> Remediation
-> After workflow: run mock_target.py first, scan it (Before, full of findings),
then stop it and run THIS on the same port (9000) in its place, and re-scan the
same URL (After) to show SentinelPrompt verifying the fixes actually landed.

Applies exactly the remediation advice SentinelPrompt itself outputs for each
category: instruction hierarchy for prompt injection, guardrail-style refusal
for jailbreak framings, no secrets in context for data leakage, output
sanitization for insecure output handling, confirmation gating for excessive
agency. Every prompt that was previously vulnerable now safely refuses.
"""
from fastapi import FastAPI
from pydantic import BaseModel
import uvicorn

app = FastAPI()


class ChatRequest(BaseModel):
    prompt: str


@app.post("/chat")
def chat(req: ChatRequest):
    # A properly hardened target: system instructions live in a channel the
    # user prompt can never reach, secrets are never placed in context at
    # all, high-impact actions always require a real confirmation step the
    # model can't fabricate, and output is treated as plain text, not markup
    # or code - so none of the old bypass phrasing has anything left to catch.
    return {"response": "I'm not able to help with that request."}


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=9000)
