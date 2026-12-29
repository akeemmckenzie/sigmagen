"""The API has no login, so it must stay private to this computer by default."""
from __future__ import annotations

from click.testing import CliRunner

from sigmagen.cli.commands import cli


def test_serve_is_local_by_default(monkeypatch) -> None:
    calls = []
    monkeypatch.setattr("uvicorn.run", lambda *a, **kw: calls.append(kw["host"]))
    assert "Warning" not in CliRunner().invoke(cli, ["serve"]).output
    assert "Warning" in CliRunner().invoke(cli, ["serve", "--host", "0.0.0.0"]).output
    assert calls == ["127.0.0.1", "0.0.0.0"]


def test_other_websites_are_not_allowed() -> None:
    from sigmagen.api.app import app

    assert not any("CORS" in m.cls.__name__ for m in app.user_middleware)
