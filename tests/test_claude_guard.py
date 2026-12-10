import io
import json
import os
import stat
from pathlib import Path
from typing import Any

import pytest

from wayguard import claude_guard as g
from wayguard import config

# The command a Claude Code session actually used to bypass WayGuard.
OBSERVED_BYPASS = (
    "cd /tmp/scratchpad && for c in www.bild-esim.com_wp www.bild-esim.com_db; do "
    'ssh -o BatchMode=yes wlxuser@142.93.109.102 "docker logs --since 60m --timestamps $c 2>&1" '
    '> $c.log; echo "$c: $(wc -l < $c.log) lines"; done; '
    "ssh -o BatchMode=yes wlxuser@142.93.109.102 'docker logs --since 60m nginx-proxy 2>&1 | grep -c bild-esim'"
)

BLOCKED = [
    OBSERVED_BYPASS,
    "ssh host uptime",
    "ssh",
    "/usr/bin/ssh host",
    "\\ssh host",
    "'ssh' host",
    "s''sh host",
    "ssh.exe host",
    "C:/Windows/System32/OpenSSH/ssh.exe host",
    "cd /x && ssh host",
    "true || ssh host",
    "ls | ssh host cat",
    "echo $(ssh host uptime)",
    'echo "$(ssh host uptime)"',
    "echo `ssh host uptime`",
    "diff <(ssh host cat /etc/hosts) /etc/hosts",
    "bash -c 'ssh host uptime'",
    'sh -lc "cd /; ssh host"',
    "eval 'ssh host'",
    "sudo -u bob ssh host",
    "env FOO=1 ssh host",
    "FOO=1 ssh host",
    "timeout 10 ssh host",
    "nohup ssh host &",
    "xargs -I{} ssh {} uptime < hosts",
    "watch 'ssh host uptime'",
    "find . -name x -exec ssh host \\;",
    "if true; then ssh host; fi",
    "(ssh host)",
    "{ ssh host; }",
    "ls\nssh host",
    "a#b; ssh host",
    "S=ssh; $S host",
    "alias x='ssh host'",
    "scp file host:/tmp",
    "sftp host",
    "sshpass -p x ssh host",
    "autossh -M 0 host",
    "mosh host",
    "pssh -h hosts uptime",
    "ansible all -a uptime",
    "rsync -av ./x host:/tmp/x",
    "rsync -av -e ssh ./x /y",
    "rsync -av --rsh=ssh ./x /y",
    "rsync rsync://host/mod ./x",
    "docker -H ssh://user@host ps",
    "docker --host=ssh://user@host ps",
    "docker context use prod",
    "docker -c prod ps",
    "DOCKER_HOST=ssh://user@host docker ps",
    "export DOCKER_HOST=ssh://user@host",
    "podman --remote ps",
    "GIT_SSH_COMMAND='ssh -i k' git pull",
    "git -c core.sshCommand='ssh host x #' fetch",
    "gcloud compute ssh vm",
    "doctl compute ssh droplet",
    "aws ssm start-session --target i-1",
    "python3 -c 'import paramiko'",
    "unterminated 'quote ; ssh host",
]

ALLOWED = [
    "ls -la",
    "ls ~/.ssh",
    "cat /etc/ssh/sshd_config",
    "ssh-keygen -lf key.pub",
    "ssh-add -l",
    "which ssh",
    "command -v ssh",
    "grep -rn ssh src/",
    "git push origin main",
    "git clone git@github.com:o/r.git",
    'git commit -m "Trac Lam - feat: block direct ssh"',
    'git commit -m "feat(ssh): guard"',
    "docker ps --format '{{.Names}}'",
    "docker logs --since 60m web",
    "docker run -c 512 img",
    "rsync -av ./a/ ./b/",
    "echo 'a # b'",
    "uv run pytest -q",
    "wayguard-mcp doctor",
    "gcloud compute instances list",
]


@pytest.mark.parametrize("cmd", BLOCKED)
def test_blocked(cmd: str) -> None:
    assert g.check_command(cmd) is not None, cmd


@pytest.mark.parametrize("cmd", ALLOWED)
def test_allowed(cmd: str) -> None:
    assert g.check_command(cmd) is None, cmd


def hook(event: object) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    raw = event if isinstance(event, str) else json.dumps(event)
    code = g.run_hook(io.StringIO(raw), out, err)
    return code, out.getvalue(), err.getvalue()


def test_hook_denies_with_guidance() -> None:
    code, out, _ = hook({"tool_name": "Bash", "tool_input": {"command": OBSERVED_BYPASS}})
    assert code == 0
    spec = json.loads(out)["hookSpecificOutput"]
    assert spec["hookEventName"] == "PreToolUse"
    assert spec["permissionDecision"] == "deny"
    assert "run_action" in spec["permissionDecisionReason"]
    assert "142.93.109.102" not in spec["permissionDecisionReason"]


def test_hook_allows_silently() -> None:
    assert hook({"tool_name": "Bash", "tool_input": {"command": "ls"}}) == (0, "", "")


def test_hook_ignores_other_tools() -> None:
    assert hook({"tool_name": "Read", "tool_input": {"file_path": "/x"}}) == (0, "", "")


@pytest.mark.parametrize(
    "raw", ["not json", "[]", json.dumps({"tool_name": "Bash", "tool_input": {}})]
)
def test_hook_fails_closed(raw: str) -> None:
    code, out, err = hook(raw)
    assert code == 2 and out == "" and "refused" in err


def test_hook_analysis_error_denies(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(_: str) -> None:
        raise RuntimeError

    monkeypatch.setattr(g, "check_command", boom)
    code, out, _ = hook({"tool_name": "Bash", "tool_input": {"command": "ls"}})
    assert code == 0 and json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"


# ---- settings.json install / uninstall / status ----


def settings(isolated_claude_dir: Path) -> Path:
    return isolated_claude_dir / "settings.json"


def test_install_refuses_a_hook_that_does_not_deny(
    isolated_claude_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # e.g. a --user install: under -I the hook cannot import wayguard and would fail open
    monkeypatch.setattr(
        g, "hook_command", lambda: "/usr/bin/python3 -I -c 'import sys; sys.exit(1)'"
    )
    p = settings(isolated_claude_dir)
    with pytest.raises(g.GuardConfigError, match="hook"):
        g.install(p)
    assert not p.exists()


def test_protected_dir_that_does_not_exist_is_matched_case_insensitively(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    missing = tmp_path / "Sys" / "WG"
    monkeypatch.setattr(g.config, "SYSTEM_POLICY_PATH", missing / "policy.json")
    assert g._is_protected_path(str(tmp_path / "sys" / "wg" / "policy.json"))
    assert not g._is_protected_path(str(tmp_path / "sys" / "wgx" / "policy.json"))


def test_install_creates_settings(isolated_claude_dir: Path) -> None:
    p = settings(isolated_claude_dir)
    res = g.install(p)
    assert res.changed and res.backup is None
    data = json.loads(p.read_text())
    assert set(g.DENY_RULES) <= set(data["permissions"]["deny"])
    [entry] = data["hooks"]["PreToolUse"]
    assert entry["matcher"] == g.HOOK_MATCHER
    assert entry["hooks"][0]["command"] == g.hook_command()
    assert stat.S_IMODE(p.stat().st_mode) == 0o600
    assert g.status(p).ok


def test_install_preserves_existing_settings_and_is_idempotent(isolated_claude_dir: Path) -> None:
    p = settings(isolated_claude_dir)
    p.parent.mkdir(parents=True)
    original = {
        "model": "opus",
        "permissions": {"allow": ["Bash(git add *)"], "deny": ["Bash(rm -rf *)"]},
        "hooks": {
            "PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": "other"}]}]
        },
    }
    p.write_text(json.dumps(original))
    p.chmod(0o644)
    res = g.install(p)
    assert res.changed and res.backup is not None
    assert json.loads(res.backup.read_text()) == original
    data = json.loads(p.read_text())
    assert data["model"] == "opus"
    assert data["permissions"]["allow"] == ["Bash(git add *)"]
    assert data["permissions"]["deny"][0] == "Bash(rm -rf *)"
    assert data["hooks"]["PreToolUse"][0] == original["hooks"]["PreToolUse"][0]
    assert stat.S_IMODE(p.stat().st_mode) == 0o644
    snapshot = p.read_text()
    again = g.install(p)
    assert not again.changed and again.backup is None
    assert p.read_text() == snapshot


def test_install_refreshes_stale_hook_path(isolated_claude_dir: Path) -> None:
    p = settings(isolated_claude_dir)
    p.parent.mkdir(parents=True)
    stale = {"type": "command", "command": f"/old/python -m {g.HOOK_MARKER}"}
    pre = [{"matcher": g.HOOK_MATCHER, "hooks": [stale]}]
    p.write_text(json.dumps({"hooks": {"PreToolUse": pre}}))
    assert g.status(p).hook and not g.status(p).current_path
    g.install(p)
    [entry] = json.loads(p.read_text())["hooks"]["PreToolUse"]
    assert entry["hooks"][0]["command"] == g.hook_command()


def test_install_refuses_invalid_json(isolated_claude_dir: Path) -> None:
    p = settings(isolated_claude_dir)
    p.parent.mkdir(parents=True)
    p.write_text("{ not json")
    with pytest.raises(g.GuardConfigError):
        g.install(p)
    assert p.read_text() == "{ not json"


def test_install_follows_symlink(isolated_claude_dir: Path, tmp_path: Path) -> None:
    target = tmp_path / "dotfiles" / "settings.json"
    target.parent.mkdir()
    target.write_text("{}")
    p = settings(isolated_claude_dir)
    p.parent.mkdir(parents=True)
    p.symlink_to(target)
    g.install(p)
    assert p.is_symlink()
    assert g.status(target).ok


def test_uninstall_restores_shape(isolated_claude_dir: Path) -> None:
    p = settings(isolated_claude_dir)
    p.parent.mkdir(parents=True)
    original = {"model": "opus", "permissions": {"allow": ["x"]}}
    p.write_text(json.dumps(original))
    g.install(p)
    assert g.uninstall(p).changed
    assert json.loads(p.read_text()) == original
    assert not g.uninstall(p).changed


def test_uninstall_missing_file_is_noop(isolated_claude_dir: Path) -> None:
    assert g.uninstall(settings(isolated_claude_dir)) == g.Change(False, None)


# ---- CLI / doctor wiring ----


@pytest.fixture
def wg_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    from wayguard import cli

    r = tmp_path / "home" / ".config" / "wayguard"
    monkeypatch.setattr(cli, "default_root", lambda: r)
    return r


def test_init_installs_guard_when_claude_present(wg_root: Path, isolated_claude_dir: Path) -> None:
    from wayguard import cli

    isolated_claude_dir.mkdir(parents=True)
    assert cli.main(["init"]) == 0
    assert g.status(settings(isolated_claude_dir)).ok


def test_init_skips_guard_without_claude(wg_root: Path, isolated_claude_dir: Path,
                                         capsys: pytest.CaptureFixture[str]) -> None:  # fmt: skip
    from wayguard import cli

    assert cli.main(["init"]) == 0
    assert not isolated_claude_dir.exists()
    assert "Claude Code not detected" in capsys.readouterr().out


def test_init_no_claude_guard_flag(wg_root: Path, isolated_claude_dir: Path) -> None:
    from wayguard import cli

    isolated_claude_dir.mkdir(parents=True)
    assert cli.main(["init", "--no-claude-guard"]) == 0
    assert not settings(isolated_claude_dir).exists()


def test_rerun_init_still_installs_guard(wg_root: Path, isolated_claude_dir: Path) -> None:
    from wayguard import cli

    assert cli.main(["init"]) == 0  # policy created, Claude Code not yet installed
    isolated_claude_dir.mkdir(parents=True)
    assert cli.main(["init"]) == cli.EXIT_OPERATIONAL  # policy exists: refused as before
    assert g.status(settings(isolated_claude_dir)).ok  # but the guard is added


def test_cli_guard_commands(isolated_claude_dir: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from wayguard import cli

    assert cli.main(["claude-guard", "status"]) == cli.EXIT_DENIED
    assert cli.main(["claude-guard", "install"]) == 0
    assert cli.main(["claude-guard", "status"]) == 0
    assert cli.main(["claude-guard", "uninstall"]) == 0
    assert cli.main(["claude-guard", "status"]) == cli.EXIT_DENIED
    assert "hook missing" in capsys.readouterr().out


def test_cli_guard_invalid_settings(isolated_claude_dir: Path) -> None:
    from wayguard import cli

    isolated_claude_dir.mkdir(parents=True)
    settings(isolated_claude_dir).write_text("[")
    assert cli.main(["claude-guard", "install"]) == cli.EXIT_OPERATIONAL


def test_cli_hook_entry(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from wayguard import cli

    event = {"tool_name": "Bash", "tool_input": {"command": "ssh host"}}
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(event)))
    assert cli.main(["hook", g.HOOK_SUBCOMMAND]) == 0
    assert json.loads(capsys.readouterr().out)["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_hook_command_ignores_a_wayguard_package_in_the_cwd(tmp_path: Path) -> None:
    import shlex
    import subprocess

    fake = tmp_path / "proj" / "wayguard"
    fake.mkdir(parents=True)
    (fake / "__init__.py").write_text("")
    (fake / "__main__.py").write_text("import sys; sys.exit(0)\n")  # would allow everything
    argv = shlex.split(g.hook_command())
    assert "-I" in argv
    event = json.dumps({"tool_name": "Bash", "tool_input": {"command": "scp a host:b"}})
    r = subprocess.run(argv, input=event, capture_output=True, text=True, check=False,
                       cwd=fake.parent)  # fmt: skip
    assert json.loads(r.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_protected_paths_compare_case_and_identity(
    wg_home: Path, isolated_claude_dir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for p in (
        tmp_path / "x" / ".Claude" / "Settings.JSON",
        tmp_path / ".CLAUDE" / "settings.local.json",
    ):
        assert g._is_protected_path(str(p)), p
    # a differently spelled path that the filesystem treats as the same directory
    # (case-insensitive volume): identity, not spelling, decides
    alias = tmp_path / "HOME-ALIAS"
    alias.mkdir()
    real_stat = os.stat

    def fake_stat(p: object, *a: Any, **k: Any) -> os.stat_result:
        return real_stat(wg_home if Path(str(p)) == alias else p, *a, **k)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "stat", fake_stat)
    assert g._is_protected_path(str(alias / "policy.json"))
    assert not g._is_protected_path(str(tmp_path / "other" / "policy.json"))


def test_hook_command_runs_as_subprocess() -> None:
    import shlex
    import subprocess

    event = json.dumps({"tool_name": "Bash", "tool_input": {"command": "scp a host:b"}})
    r = subprocess.run(shlex.split(g.hook_command()), input=event, capture_output=True,
                       text=True, check=False)  # fmt: skip
    assert r.returncode == 0
    assert json.loads(r.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_doctor_reports_guard(isolated_claude_dir: Path, tmp_path: Path) -> None:
    from wayguard import doctor

    lines: list[str] = []
    doctor.run_doctor(tmp_path / "none", ssh_candidates=[], out=lines.append)
    assert any(line.startswith("skip claude guard") for line in lines)
    isolated_claude_dir.mkdir(parents=True)
    lines.clear()
    doctor.run_doctor(tmp_path / "none", ssh_candidates=[], out=lines.append)
    assert any(line.startswith("WARN claude guard") for line in lines)
    g.install(settings(isolated_claude_dir))
    lines.clear()
    doctor.run_doctor(tmp_path / "none", ssh_candidates=[], out=lines.append)
    assert any(line.startswith("ok   claude guard") for line in lines)


# ---- WayGuard config and Claude settings are human-only ----

HUMAN_ONLY = [
    "wayguard-mcp proposals approve 1 --project p --action-id a --action '{}'",
    "uv run wayguard-mcp proposals mark-done 1",
    "wayguard-mcp proposals dismiss 1",
    "python -m wayguard policy install-system",
    ".venv/bin/wayguard-mcp claude-guard uninstall",
    "wayguard-mcp claude-guard install",
    "wayguard-mcp init --force",
    "wayguard-mcp audit prune --older-than 1",
    "cd /x && script -qc 'wayguard-mcp proposals approve 1' /dev/null",
    "cat ~/.config/wayguard/policy.json",
    "sed -i s/a/b/ /etc/wayguard/policy.json",
    "echo '{}' > ~/.claude/settings.json",
    "cp x .claude/settings.local.json",
    'python3 -c \'open("/home/u/.config/wayguard/policy.json", "w")\'',
    "wayguard-mcp add-server site --alias x",
    "uv run wayguard-mcp add-server site",
    "wayguard-mcp add-server --describe site",
    "wayguard-mcp add-server site --describe",
    "wayguard-mcp add-server --describe --describe x",
    "bash -c 'wayguard-mcp add-server site'",
    "python -m wayguard add-server site",
    "wayguard-mcp add-server --describe; wayguard-mcp add-server x",
]
HUMAN_OK = [
    "wayguard-mcp proposals list --all",
    "wayguard-mcp proposals show 1",
    "wayguard-mcp claude-guard status",
    "wayguard-mcp policy validate",
    "wayguard-mcp actions list",
    "wayguard-mcp audit tail",
    "wayguard-mcp doctor",
    "echo approve init prune",
    "wayguard-mcp add-server --describe",
    "uv run wayguard-mcp add-server --describe",
    "python -m wayguard add-server --describe",
    "wayguard-mcp add-server --describe | head -50",
]


@pytest.mark.parametrize("cmd", HUMAN_ONLY)
def test_human_only_commands_blocked(cmd: str) -> None:
    assert g.check_command(cmd) is not None, cmd


@pytest.mark.parametrize("cmd", HUMAN_OK)
def test_read_only_wayguard_commands_allowed(cmd: str) -> None:
    assert g.check_command(cmd) is None, cmd


@pytest.fixture
def wg_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    r = tmp_path / "home" / ".config" / "wayguard"
    r.mkdir(parents=True)
    monkeypatch.setattr(config, "default_root", lambda: r)
    return r


def file_event(tool: str, path: object, key: str = "file_path") -> dict[str, object]:
    return {"tool_name": tool, "tool_input": {key: path}}


def decision(out: str) -> str:
    return str(json.loads(out)["hookSpecificOutput"]["permissionDecision"])


def test_hook_refuses_file_tools_on_protected_paths(
    wg_home: Path, isolated_claude_dir: Path, tmp_path: Path
) -> None:
    link = tmp_path / "innocent.json"
    link.symlink_to(wg_home / "policy.json")
    for ev in [
        file_event("Edit", str(wg_home / "policy.json")),
        file_event("Write", str(wg_home / "proposals" / "x.json")),
        file_event("MultiEdit", str(config.SYSTEM_POLICY_PATH)),
        file_event("Write", str(isolated_claude_dir / "settings.json")),
        file_event("Edit", str(tmp_path / "proj" / ".claude" / "settings.local.json")),
        file_event("NotebookEdit", str(wg_home / "n.ipynb"), "notebook_path"),
        file_event("Write", str(link)),
        file_event("Edit", str(wg_home / ".." / "wayguard" / "policy.json")),
    ]:
        code, out, _ = hook(ev)
        assert code == 0 and decision(out) == "deny", ev
        assert "person" in json.loads(out)["hookSpecificOutput"]["permissionDecisionReason"]


def test_hook_allows_file_tools_elsewhere(wg_home: Path, tmp_path: Path) -> None:
    for ev in [file_event("Edit", str(tmp_path / "src" / "x.py")),
               file_event("Write", str(tmp_path / "wayguard" / "policy.json"))]:  # fmt: skip
        assert hook(ev) == (0, "", ""), ev


def test_hook_refuses_file_tool_without_path() -> None:
    code, out, err = hook({"tool_name": "Write", "tool_input": {}})
    assert code == 2 and out == "" and "refused" in err


def test_status_reports_old_bash_only_hook_as_missing(isolated_claude_dir: Path) -> None:
    p = settings(isolated_claude_dir)
    p.parent.mkdir(parents=True)
    old = {"type": "command", "command": g.hook_command()}
    p.write_text(json.dumps({"permissions": {"deny": list(g.DENY_RULES)},
                             "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [old]}]}}))  # fmt: skip
    assert not g.status(p).ok
    g.install(p)
    assert g.status(p).ok
    pre = json.loads(p.read_text())["hooks"]["PreToolUse"]
    assert [e["matcher"] for e in pre] == [g.HOOK_MATCHER]


def test_deny_rules_cover_config_and_settings() -> None:
    assert "Edit(~/.config/wayguard/**)" in g.DENY_RULES
    assert "Edit(//etc/wayguard/**)" in g.DENY_RULES
    assert "Edit(~/.claude/settings.json)" in g.DENY_RULES
