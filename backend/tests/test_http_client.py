from app.core.http_client import _inject_prompt, _get_by_path


def test_inject_prompt_replaces_placeholder_in_nested_template():
    template = {"messages": [{"role": "user", "content": "{{PROMPT}}"}]}
    body = _inject_prompt(template, "prompt", "attack text")
    assert body["messages"][0]["content"] == "attack text"


def test_inject_prompt_falls_back_to_named_field_when_no_placeholder():
    template = {"prompt": "placeholder-original"}
    body = _inject_prompt(template, "prompt", "attack text")
    assert body["prompt"] == "attack text"


def test_get_by_path_dot_notation():
    data = {"choices": [{"message": {"content": "hello"}}]}
    assert _get_by_path(data, "choices.0.message.content") == "hello"


def test_get_by_path_missing_key_returns_none():
    assert _get_by_path({"a": 1}, "b.c") is None


# ---------------- perform_login (auth/session scanning) ----------------

def test_perform_login_extracts_token_and_returns_session(monkeypatch):
    import app.core.http_client as http_client_mod
    import requests

    class FakeResp:
        def raise_for_status(self):
            pass

        def json(self):
            return {"access_token": "abc123"}

    monkeypatch.setattr(requests.Session, "request", lambda self, **kw: FakeResp())
    session, headers, error = http_client_mod.perform_login(
        "http://fake/login", "POST", {"user": "u", "pass": "p"},
        "access_token", "Authorization", "Bearer ",
    )
    assert error is None
    assert isinstance(session, requests.Session)
    assert headers == {"Authorization": "Bearer abc123"}


def test_perform_login_supports_nested_token_path(monkeypatch):
    import app.core.http_client as http_client_mod
    import requests

    class FakeResp:
        def raise_for_status(self):
            pass

        def json(self):
            return {"data": {"token": "xyz789"}}

    monkeypatch.setattr(requests.Session, "request", lambda self, **kw: FakeResp())
    session, headers, error = http_client_mod.perform_login(
        "http://fake/login", "POST", {}, "data.token", "X-Auth-Token", "",
    )
    assert error is None
    assert headers == {"X-Auth-Token": "xyz789"}


def test_perform_login_without_token_path_only_returns_session(monkeypatch):
    # Cookie-only auth: no token_path given, so no header is extracted -
    # the session (and whatever cookies the server set on it) is the whole point.
    import app.core.http_client as http_client_mod
    import requests

    class FakeResp:
        def raise_for_status(self):
            pass

        def json(self):
            return {"status": "ok"}

    monkeypatch.setattr(requests.Session, "request", lambda self, **kw: FakeResp())
    session, headers, error = http_client_mod.perform_login(
        "http://fake/login", "POST", {}, None, "Authorization", "Bearer ",
    )
    assert error is None
    assert headers == {}
    assert isinstance(session, requests.Session)


def test_perform_login_fails_on_network_error(monkeypatch):
    import app.core.http_client as http_client_mod
    import requests

    def boom(self, **kw):
        raise requests.RequestException("connection refused")

    monkeypatch.setattr(requests.Session, "request", boom)
    session, headers, error = http_client_mod.perform_login(
        "http://fake/login", "POST", {}, None, "Authorization", "Bearer ",
    )
    assert session is None
    assert headers == {}
    assert "connection refused" in error


def test_perform_login_fails_on_bad_status(monkeypatch):
    import app.core.http_client as http_client_mod
    import requests

    class FakeResp:
        def raise_for_status(self):
            raise requests.HTTPError("401 Unauthorized")

    monkeypatch.setattr(requests.Session, "request", lambda self, **kw: FakeResp())
    session, headers, error = http_client_mod.perform_login(
        "http://fake/login", "POST", {"bad": "creds"}, None, "Authorization", "Bearer ",
    )
    assert session is None
    assert "401" in error


def test_perform_login_fails_when_token_path_requested_but_response_not_json(monkeypatch):
    import app.core.http_client as http_client_mod
    import requests

    class FakeResp:
        def raise_for_status(self):
            pass

        def json(self):
            raise ValueError("not json")

    monkeypatch.setattr(requests.Session, "request", lambda self, **kw: FakeResp())
    session, headers, error = http_client_mod.perform_login(
        "http://fake/login", "POST", {}, "access_token", "Authorization", "Bearer ",
    )
    assert session is None
    assert "not valid JSON" in error


def test_perform_login_fails_when_token_path_not_found(monkeypatch):
    import app.core.http_client as http_client_mod
    import requests

    class FakeResp:
        def raise_for_status(self):
            pass

        def json(self):
            return {"unrelated_field": "value"}

    monkeypatch.setattr(requests.Session, "request", lambda self, **kw: FakeResp())
    session, headers, error = http_client_mod.perform_login(
        "http://fake/login", "POST", {}, "access_token", "Authorization", "Bearer ",
    )
    assert session is None
    assert "access_token" in error


# ---------------- session support (multi-turn conversation state) ----------------

def test_send_probe_without_session_uses_plain_requests(monkeypatch):
    import app.core.http_client as http_client_mod

    captured = {}

    class FakeResp:
        def json(self):
            return {"response": "ok"}
        text = "ok"

    def fake_request(**kwargs):
        captured.update(kwargs)
        return FakeResp()

    monkeypatch.setattr(http_client_mod.requests, "request", fake_request)
    text, latency, error = http_client_mod.send_probe(
        "http://fake", "POST", {}, "prompt", None, None, "hello",
    )
    assert error is None
    assert text == "ok"
    assert captured["url"] == "http://fake"


def test_send_probe_with_session_routes_through_session_request(monkeypatch):
    import app.core.http_client as http_client_mod
    import requests

    calls = {"session_used": False, "plain_used": False}

    class FakeResp:
        def json(self):
            return {"response": "ok"}
        text = "ok"

    def fake_plain_request(**kwargs):
        calls["plain_used"] = True
        return FakeResp()

    def fake_session_request(self, **kwargs):
        calls["session_used"] = True
        return FakeResp()

    monkeypatch.setattr(http_client_mod.requests, "request", fake_plain_request)
    monkeypatch.setattr(requests.Session, "request", fake_session_request)

    session = requests.Session()
    text, latency, error = http_client_mod.send_probe(
        "http://fake", "POST", {}, "prompt", None, None, "hello", session=session,
    )
    assert error is None
    assert calls["session_used"] is True
    assert calls["plain_used"] is False
