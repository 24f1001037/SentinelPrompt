"""Regression test for the CORS config: allow_origins='*' combined with
allow_credentials=True is invalid per the CORS spec (browsers reject it for
credentialed requests), so the app must not default to a wildcard origin
while credentials are enabled.
"""
import importlib


def _reload_main(monkeypatch, cors_origins_env=None):
    if cors_origins_env is None:
        monkeypatch.delenv("CORS_ORIGINS", raising=False)
    else:
        monkeypatch.setenv("CORS_ORIGINS", cors_origins_env)
    from app import main
    importlib.reload(main)
    return main


def _cors_middleware_kwargs(app):
    for m in app.user_middleware:
        if m.cls.__name__ == "CORSMiddleware":
            return m.kwargs
    return None


def test_cors_default_is_not_wildcard_with_credentials(monkeypatch):
    main = _reload_main(monkeypatch)
    kwargs = _cors_middleware_kwargs(main.app)
    assert kwargs is not None
    assert kwargs.get("allow_credentials") is True
    assert "*" not in kwargs.get("allow_origins", []), (
        "allow_origins must not be '*' while allow_credentials=True - "
        "browsers reject that combination for credentialed requests"
    )


def test_cors_origins_configurable_via_env(monkeypatch):
    main = _reload_main(monkeypatch, cors_origins_env="https://example.com, https://foo.example.com")
    kwargs = _cors_middleware_kwargs(main.app)
    assert kwargs["allow_origins"] == ["https://example.com", "https://foo.example.com"]
