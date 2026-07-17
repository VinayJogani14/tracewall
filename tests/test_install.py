"""Install wiring + doctor diagnostics. The hook must resolve regardless of PATH
(the 'works on my machine' trap), and the install must stay idempotent."""

import json
import sys

import pytest

from tracewall import install


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("TRACEWALL_HOME", str(tmp_path / "tw"))
    monkeypatch.setattr(install, "_claude_settings_path", lambda: tmp_path / "settings.json")
    yield


def test_hook_command_is_absolute_python_module():
    cmd = install._hook_command()
    assert cmd.startswith(sys.executable)
    assert "-m tracewall hook" in cmd


def test_check_hook_wired_detects_both_forms():
    settings = {"hooks": {
        "PreToolUse": [{"hooks": [{"command": "/venv/bin/python -m tracewall hook"}]}],
        "PostToolUse": [{"hooks": [{"command": "tracewall hook"}]}],  # legacy bare form
    }}
    assert install.check_hook_wired(settings) == (True, True)


def test_check_hook_wired_missing():
    assert install.check_hook_wired({}) == (False, False)


def test_install_writes_robust_hook_and_is_idempotent(tmp_path):
    path, mode = install.install_claude_code(enforce=False)
    data = json.loads(path.read_text())
    cmd = data["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
    assert "-m tracewall hook" in cmd

    # Running again must not add a duplicate.
    install.install_claude_code(enforce=False)
    data2 = json.loads(path.read_text())
    assert len(data2["hooks"]["PreToolUse"]) == 1
    assert len(data2["hooks"]["PostToolUse"]) == 1


def test_install_preserves_existing_settings(tmp_path):
    path = tmp_path / "settings.json"
    path.write_text(json.dumps({"model": "sonnet", "theme": "dark"}))
    install.install_claude_code(enforce=False)
    data = json.loads(path.read_text())
    assert data["model"] == "sonnet"
    assert data["theme"] == "dark"
    assert "hooks" in data


def test_doctor_returns_checks():
    checks = install.doctor()
    names = {c["name"] for c in checks}
    assert "package importable" in names
    assert "config valid" in names
    assert all("ok" in c and "detail" in c for c in checks)
