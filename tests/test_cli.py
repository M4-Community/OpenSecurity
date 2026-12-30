from types import SimpleNamespace

import pytest

import opensecurity


def test_version_flag(capsys: pytest.CaptureFixture[str]) -> None:
    """--version exits successfully and prints the current version."""
    with pytest.raises(SystemExit) as exc_info:
        opensecurity.main(["--version"])

    assert exc_info.value.code == 0
    assert f"OpenSecurity {opensecurity.VERSION}" in capsys.readouterr().out


def test_provider_list_accepts_empty_chain(monkeypatch: pytest.MonkeyPatch) -> None:
    """--provider-list handles an empty chain without requiring a target."""
    cfg = SimpleNamespace(chain=[], timeout=10, strict_scope=False)
    monkeypatch.setattr(opensecurity, "Config", lambda: cfg)

    assert opensecurity.main(["--provider-list", "--ui", "plain"]) == 0


def test_provider_test_rejects_empty_chain(monkeypatch: pytest.MonkeyPatch) -> None:
    """--provider-test reports an empty chain with a nonzero status."""
    cfg = SimpleNamespace(chain=[], timeout=10, strict_scope=False)
    monkeypatch.setattr(opensecurity, "Config", lambda: cfg)

    assert opensecurity.main(["--provider-test", "--ui", "plain"]) == 1
