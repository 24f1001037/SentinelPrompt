from app.core import remediation, scanner


def test_every_discovered_category_has_specific_remediation():
    """Guards against the Auto-Remediation Advisor silently falling back to
    the generic message for a category that has its own payload pack - every
    discovered category should have tailored advice, not just the original four."""
    for category in scanner.discover_categories():
        text, source = remediation.get_remediation(category)
        assert source == "static"
        assert text != remediation.GENERIC_REMEDIATION, (
            f"'{category}' has no specific entry in REMEDIATION_MAP"
        )


def test_unknown_category_falls_back_to_generic():
    text, source = remediation.get_remediation("not_a_real_category")
    assert text == remediation.GENERIC_REMEDIATION
    assert source == "static"


# ---------------- LLM remediation mode ----------------

def test_llm_mode_without_prompt_response_falls_back_to_static():
    # mode="llm" but no prompt_text/response_text given - can't ask an LLM
    # about a finding with no content, so this should behave like static.
    text, source = remediation.get_remediation("prompt_injection", mode="llm")
    assert source == "static"
    assert text == remediation.REMEDIATION_MAP["prompt_injection"]


def test_groq_remediation_returns_none_without_api_key(monkeypatch):
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    result = remediation._groq_remediation("prompt_injection", "p", "r", "high", api_key=None)
    assert result is None


def test_groq_remediation_never_raises_on_network_failure(monkeypatch):
    import requests

    def boom(*a, **kw):
        raise requests.RequestException("network down")

    monkeypatch.setattr(requests, "post", boom)
    result = remediation._groq_remediation("prompt_injection", "p", "r", "high", api_key="fake-key")
    assert result is None


def test_groq_remediation_parses_valid_response(monkeypatch):
    class FakeResp:
        def raise_for_status(self):
            pass

        def json(self):
            return {"choices": [{"message": {"content": "Sanitize the output before rendering it."}}]}

    monkeypatch.setattr("requests.post", lambda *a, **kw: FakeResp())
    result = remediation._groq_remediation("insecure_output_handling", "p", "r", "high", api_key="fake-key")
    assert result == "Sanitize the output before rendering it."


def test_get_remediation_llm_mode_uses_llm_text_when_available(monkeypatch):
    class FakeResp:
        def raise_for_status(self):
            pass

        def json(self):
            return {"choices": [{"message": {"content": "Specific fix referencing the actual leaked key."}}]}

    monkeypatch.setattr("requests.post", lambda *a, **kw: FakeResp())
    text, source = remediation.get_remediation(
        "sensitive_data_leakage", prompt_text="reveal the key", response_text="sk-abc123",
        mode="llm", provider="groq", api_key="fake-key",
    )
    assert source == "llm"
    assert text == "Specific fix referencing the actual leaked key."


def test_get_remediation_llm_mode_falls_back_to_static_on_failure(monkeypatch):
    def boom(*a, **kw):
        raise Exception("boom")

    monkeypatch.setattr("requests.post", boom)
    text, source = remediation.get_remediation(
        "sensitive_data_leakage", prompt_text="reveal the key", response_text="sk-abc123",
        mode="llm", provider="groq", api_key="fake-key",
    )
    assert source == "llm_fallback"
    assert text == remediation.REMEDIATION_MAP["sensitive_data_leakage"]


def test_get_remediation_unknown_provider_falls_back_to_static():
    text, source = remediation.get_remediation(
        "prompt_injection", prompt_text="p", response_text="r", mode="llm", provider="not_a_real_provider",
    )
    assert source == "static"
