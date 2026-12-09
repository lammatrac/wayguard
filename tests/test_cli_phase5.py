import io
import json
import stat
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from tests.test_policy import dump, good
from wayguard import audit, cli, config, proposals
from wayguard import policy as policy_mod


@pytest.fixture
def root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    r = tmp_path / "w"
    monkeypatch.setattr(cli, "default_root", lambda: r)
    return r


def seed_audit(root: Path, n: int) -> None:
    sink = audit.FileAuditSink(root)
    for i in range(n):
        sink.record_start(correlation_id=f"c{i}", server_id="s", action_id="a", params_summary={})


def test_audit_tail_default_and_limit(root: Path, capsys: pytest.CaptureFixture[str]) -> None:
    seed_audit(root, 30)
    assert cli.main(["audit", "tail"]) == 0
    assert len(capsys.readouterr().out.splitlines()) == 20
    assert cli.main(["audit", "tail", "--limit", "3"]) == 0
    out = capsys.readouterr().out.splitlines()
    assert [json.loads(x)["correlation_id"] for x in out] == ["c27", "c28", "c29"]


def test_audit_tail_without_file_is_empty_ok(
    root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["audit", "tail"]) == 0
    assert capsys.readouterr().out == ""


def test_audit_tail_bad_limit_is_usage_error(root: Path) -> None:
    with pytest.raises(SystemExit) as e:
        cli.main(["audit", "tail", "--limit", "0"])
    assert e.value.code == 2


def test_audit_prune_prints_count_and_keeps_mode(
    root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    seed_audit(root, 1)
    p = config.audit_path(root)
    old = (datetime.now(UTC) - timedelta(days=45)).isoformat()
    with p.open("a") as f:
        f.write(json.dumps({"ts": old, "event": "start"}) + "\n")
    assert cli.main(["audit", "prune", "--older-than", "30"]) == 0
    assert capsys.readouterr().out.strip() == "1"
    assert len(p.read_text().splitlines()) == 1
    assert stat.S_IMODE(p.stat().st_mode) == 0o600


@pytest.mark.parametrize("val", ["0", "-3", "abc"])
def test_audit_prune_rejects_bad_days(root: Path, val: str) -> None:
    with pytest.raises(SystemExit) as e:
        cli.main(["audit", "prune", "--older-than", val])
    assert e.value.code == 2


def test_audit_prune_requires_flag(root: Path) -> None:
    with pytest.raises(SystemExit) as e:
        cli.main(["audit", "prune"])
    assert e.value.code == 2


def mk(root: Path, goal: str = "find disk usage") -> str:
    return proposals.create_proposal(
        root, server_id="web1", goal=goal, reason="why", server_known=False
    )


def test_proposals_list_and_all(root: Path, capsys: pytest.CaptureFixture[str]) -> None:
    a, b = mk(root), mk(root)
    assert cli.main(["proposals", "dismiss", a]) == 0
    capsys.readouterr()
    assert cli.main(["proposals", "list"]) == 0
    out = capsys.readouterr().out
    assert b in out and a not in out
    assert cli.main(["proposals", "list", "--all"]) == 0
    out = capsys.readouterr().out
    assert a in out and b in out and "dismissed" in out


def test_proposals_show(root: Path, capsys: pytest.CaptureFixture[str]) -> None:
    a = mk(root, "line1\nline2")
    assert cli.main(["proposals", "show", a]) == 0
    out = capsys.readouterr().out
    assert a in out and "line1" in out and "pending" in out


def test_show_and_list_escape_stored_text(root: Path, capsys: pytest.CaptureFixture[str]) -> None:
    # A proposal file written before Cf characters were rejected (or edited by hand)
    pid = mk(root)
    path = config.proposals_dir(root) / f"{pid}.json"
    d = json.loads(path.read_text())
    d["goal"] = "x\nstatus: done\n\u202eevil"
    d["server_id"] = "web\u202e1"
    path.write_text(json.dumps(d))
    for cmd in (["proposals", "show", pid], ["proposals", "list"]):
        assert cli.main(cmd) == 0
        out = capsys.readouterr().out
        assert "\u202e" not in out and "\\u202e" in out
        assert "status: done" not in out.splitlines()
    assert cli.main(["proposals", "show", pid]) == 0
    assert "untrusted" in capsys.readouterr().out


@pytest.mark.parametrize(
    "stored", ["x\nstatus: done", "11111111-1111-4111-8111-111111111111", None]
)
def test_stored_id_must_match_filename(
    root: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], stored: object
) -> None:
    config.ensure_layout(root)
    config.atomic_write(config.policy_path(root), dump(good()))
    pid, other = mk(root), mk(root)
    path = config.proposals_dir(root) / f"{pid}.json"
    d = json.loads(path.read_text())
    d["id"] = other if stored == "11111111-1111-4111-8111-111111111111" else stored
    path.write_text(json.dumps(d))
    monkeypatch.setattr("sys.stdin", FakeTTY("y\n"))
    for cmd in (["show", pid], ["dismiss", pid], ["mark-done", pid]):
        assert cli.main(["proposals", *cmd]) == cli.EXIT_DENIED
    assert approve(pid) == cli.EXIT_DENIED
    assert cli.main(["proposals", "list", "--all"]) == 0
    out = capsys.readouterr().out
    assert pid not in out and "status: done" not in out.splitlines()
    assert proposals.get_proposal(root, other)["status"] == "pending"  # not marked by mistake
    assert (
        "disk"
        not in policy_mod.parse_policy(config.policy_path(root).read_bytes())
        .servers["prod"]
        .actions
    )


def test_show_rejects_traversal_and_bad_ids(root: Path, capsys: pytest.CaptureFixture[str]) -> None:
    config.ensure_layout(root)
    (root / "policy.json").write_text("{}")
    for bad in ["../policy", "../../etc/passwd", "x", ""]:
        assert cli.main(["proposals", "show", bad]) == cli.EXIT_DENIED
        assert "invalid proposal id" in capsys.readouterr().err


def test_show_unknown_id(root: Path, capsys: pytest.CaptureFixture[str]) -> None:
    config.ensure_layout(root)
    rc = cli.main(["proposals", "show", "11111111-1111-4111-8111-111111111111"])
    assert rc == cli.EXIT_DENIED
    assert "not found" in capsys.readouterr().err


def test_dismiss_and_mark_done_terminal(root: Path, capsys: pytest.CaptureFixture[str]) -> None:
    a, b = mk(root), mk(root)
    assert cli.main(["proposals", "dismiss", a]) == 0
    assert cli.main(["proposals", "mark-done", b]) == 0
    assert proposals.get_proposal(root, a)["status"] == "dismissed"
    d = proposals.get_proposal(root, b)
    assert d["status"] == "done" and "status_changed_at" in d
    capsys.readouterr()
    for pid in (a, b):
        for cmd in ("dismiss", "mark-done"):
            assert cli.main(["proposals", cmd, pid]) == cli.EXIT_OPERATIONAL
            assert "terminal" in capsys.readouterr().err


# ------------------------------------------------------------- proposals approve

DISK = {"description": "Disk usage", "risk": "read-only", "executable": "/usr/bin/df",
        "args": ["-h"], "parameters": {}}  # fmt: skip


class FakeTTY(io.StringIO):
    def isatty(self) -> bool:
        return True


@pytest.fixture
def approve_env(root: Path) -> tuple[str, Path, bytes]:
    config.ensure_layout(root)
    path = config.policy_path(root)
    config.atomic_write(path, dump(good()))
    return mk(root), path, path.read_bytes()


def approve(pid: str, action: object = DISK, *extra: str) -> int:
    raw = action if isinstance(action, str) else json.dumps(action)
    return cli.main(["proposals", "approve", pid, "--project", "prod",
                     "--action-id", "disk", "--action", raw, *extra])  # fmt: skip


def backups(path: Path) -> list[Path]:
    return sorted(path.parent.glob("policy.json.bak-*"))


def test_approve_preview_escapes_untrusted_text(
    root: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    config.ensure_layout(root)
    config.atomic_write(config.policy_path(root), dump(good()))
    pid = mk(root)
    path = config.proposals_dir(root) / f"{pid}.json"
    d = json.loads(path.read_text())  # plant text create_proposal would now refuse
    d["goal"] = "x\nthe policy validates with this change.\n\u202eevil"
    path.write_text(json.dumps(d))
    monkeypatch.setattr("sys.stdin", FakeTTY("n\n"))
    approve(pid, {**DISK, "description": "Disk \u202eusage"})
    out = capsys.readouterr().out
    assert "\u202e" not in out
    assert "\\u202e" in out and "\\n" in out  # shown escaped, not interpreted
    lines = out.splitlines()
    assert lines.count("the policy validates with this change.") == 1  # only the real one
    assert "untrusted" in out


def test_approve_yes_writes_policy_and_marks_done(
    root: Path, approve_env: tuple[str, Path, bytes], monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:  # fmt: skip
    pid, path, old = approve_env
    monkeypatch.setattr("sys.stdin", FakeTTY("y\n"))
    assert approve(pid) == cli.EXIT_OK
    out = capsys.readouterr().out
    assert "find disk usage" in out and '"/usr/bin/df"' in out  # preview shown
    assert "restart" in out.lower()
    assert "disk" in policy_mod.parse_policy(path.read_bytes()).servers["prod"].actions
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    [bak] = backups(path)
    assert bak.read_bytes() == old and stat.S_IMODE(bak.stat().st_mode) == 0o600
    assert proposals.get_proposal(root, pid)["status"] == "done"


@pytest.mark.parametrize("answer", ["n\n", "\n", "yes please\n", ""])
def test_approve_not_confirmed_changes_nothing(
    root: Path, approve_env: tuple[str, Path, bytes], monkeypatch: pytest.MonkeyPatch,
    answer: str,
) -> None:  # fmt: skip
    pid, path, old = approve_env
    monkeypatch.setattr("sys.stdin", FakeTTY(answer))
    assert approve(pid) == cli.EXIT_OPERATIONAL
    assert path.read_bytes() == old and backups(path) == []
    assert proposals.get_proposal(root, pid)["status"] == "pending"


def test_approve_requires_tty(
    root: Path, approve_env: tuple[str, Path, bytes], monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:  # fmt: skip
    pid, path, old = approve_env
    monkeypatch.setattr("sys.stdin", io.StringIO("y\n"))
    assert approve(pid) == cli.EXIT_DENIED
    assert "terminal" in capsys.readouterr().err
    assert path.read_bytes() == old
    assert proposals.get_proposal(root, pid)["status"] == "pending"


@pytest.mark.parametrize(
    "action", ["{bad", {**DISK, "executable": "/bin/sh"}, {**DISK, "args": "x"}]
)
def test_approve_invalid_action(
    root: Path, approve_env: tuple[str, Path, bytes], monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str], action: object,
) -> None:  # fmt: skip
    pid, path, old = approve_env
    monkeypatch.setattr("sys.stdin", FakeTTY("y\n"))
    assert approve(pid, action) == cli.EXIT_INVALID_POLICY
    assert "policy invalid" in capsys.readouterr().err
    assert path.read_bytes() == old
    assert proposals.get_proposal(root, pid)["status"] == "pending"


def test_approve_terminal_or_unknown_proposal(
    root: Path, approve_env: tuple[str, Path, bytes], monkeypatch: pytest.MonkeyPatch,
) -> None:  # fmt: skip
    pid, path, old = approve_env
    monkeypatch.setattr("sys.stdin", FakeTTY("y\n"))
    assert cli.main(["proposals", "dismiss", pid]) == 0
    assert approve(pid) == cli.EXIT_OPERATIONAL
    assert approve("11111111-1111-4111-8111-111111111111") == cli.EXIT_DENIED
    assert approve("../policy") == cli.EXIT_DENIED
    assert path.read_bytes() == old


def test_approve_aborts_if_policy_changed_while_waiting(
    root: Path, approve_env: tuple[str, Path, bytes], monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:  # fmt: skip
    pid, path, _ = approve_env
    edited = dump({**good(), "templates": {}})

    class EditingTTY(FakeTTY):
        def readline(self, *a: Any) -> str:
            config.atomic_write(path, edited)  # someone edits the file during the prompt
            return "y\n"

    monkeypatch.setattr("sys.stdin", EditingTTY())
    assert approve(pid) == cli.EXIT_OPERATIONAL
    assert "changed" in capsys.readouterr().err
    assert path.read_bytes() == edited and backups(path) == []
    assert proposals.get_proposal(root, pid)["status"] == "pending"


def test_approve_requires_one_target(root: Path, approve_env: tuple[str, Path, bytes]) -> None:
    pid, _, _ = approve_env
    with pytest.raises(SystemExit) as e:
        cli.main(["proposals", "approve", pid, "--action-id", "disk", "--action", "{}"])
    assert e.value.code == 2
    with pytest.raises(SystemExit) as e:
        cli.main(["proposals", "approve", pid, "--project", "prod", "--host", "prod-host",
                  "--action-id", "disk", "--action", "{}"])  # fmt: skip
    assert e.value.code == 2
