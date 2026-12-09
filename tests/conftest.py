import os
from pathlib import Path

import pytest

from wayguard import claude_guard, config


@pytest.fixture(autouse=True)
def isolated_claude_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Never let a test read or edit the real ~/.claude/settings.json."""
    d = tmp_path / "claude-home" / ".claude"
    monkeypatch.setattr(claude_guard, "claude_dir", lambda: d)
    return d


@pytest.fixture(autouse=True)
def no_system_policy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Never let a real /etc/wayguard on the test machine switch tests to system mode."""
    monkeypatch.setattr(
        config, "SYSTEM_POLICY_PATH", tmp_path / "no-system" / "wayguard" / "policy.json"
    )


@pytest.fixture
def system_policy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """System mode in a tmp tree: the test user stands in for root (file not created)."""
    top = tmp_path / "sys"
    d = top / "etc" / "wayguard"
    d.mkdir(parents=True)
    for p in (top, top / "etc", d):
        p.chmod(0o755)
    monkeypatch.setattr(config, "SYSTEM_POLICY_PATH", d / "policy.json")
    monkeypatch.setattr(config, "SYSTEM_OWNER_UID", os.getuid())
    monkeypatch.setattr(config, "SYSTEM_TRUST_ROOT", top)
    return d / "policy.json"


def write_system(path: Path, data: bytes, mode: int = 0o644) -> None:
    path.write_bytes(data)
    path.chmod(mode)
