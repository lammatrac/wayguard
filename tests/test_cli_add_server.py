import json
import stat
from pathlib import Path
from typing import Any

import pytest

from tests.conftest import write_system
from tests.test_cli_phase5 import FakeTTY, root, sudo_calls  # noqa: F401 - fixtures
from tests.test_policy import dump, with_templates
from wayguard import cli, config, privileged
from wayguard import policy as policy_mod

FULL = ["add-server", "site", "--host", "new-host", "--alias", "new-debug",
        "--host-description", "New box", "--description", "New site",
        "--use", "wp", "--var", "project_dir=/srv/site"]  # fmt: skip


@pytest.fixture
def env(root: Path) -> tuple[Path, bytes]:  # noqa: F811
    config.ensure_layout(root)
    path = config.policy_path(root)
    config.atomic_write(path, dump(with_templates()))
    return path, path.read_bytes()


def backups(path: Path) -> list[Path]:
    return sorted(path.parent.glob("policy.json.bak-*"))


def run(monkeypatch: pytest.MonkeyPatch, argv: list[str], stdin: str) -> int:
    monkeypatch.setattr("sys.stdin", FakeTTY(stdin))
    return cli.main(argv)


def test_add_server_all_options_writes_user_policy(
    env: tuple[Path, bytes], monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:  # fmt: skip
    path, old = env
    assert run(monkeypatch, FULL, "y\n") == cli.EXIT_OK
    out = capsys.readouterr().out
    p = policy_mod.parse_policy(path.read_bytes())
    s = p.servers["site"]
    assert "debug_tail" in s.actions and s.description == "New site"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    [bak] = backups(path)
    assert bak.read_bytes() == old
    assert "restart" in out.lower()
    assert "actions list --server site" in out


def test_add_server_prompts_for_missing(
    env: tuple[Path, bytes], monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:  # fmt: skip
    path, _ = env
    # host id, alias, host description, templates (number), project_dir, description, confirm
    answers = "new-host\nnew-debug\n\n1\n/srv/p\nPrompted site\ny\n"
    assert run(monkeypatch, ["add-server", "site"], answers) == cli.EXIT_OK
    d = json.loads(path.read_bytes())
    assert d["hosts"]["new-host"] == {"ssh_alias": "new-debug"}
    assert d["projects"]["site"] == {
        "enabled": True, "host": "new-host", "description": "Prompted site",
        "use": ["wp"], "vars": {"project_dir": "/srv/p"},
    }  # fmt: skip
    out = capsys.readouterr().out
    assert "1. wp" in out and "prod-host" in out


def test_add_server_existing_host_never_asks_alias(
    env: tuple[Path, bytes], monkeypatch: pytest.MonkeyPatch
) -> None:
    path, _ = env
    argv = ["add-server", "site", "--host", "prod-host", "--use", "wp,nginx"]
    # project_dir, description, confirm: no alias or host-description line
    assert run(monkeypatch, argv, "/srv/p\n\ny\n") == cli.EXIT_OK
    d = json.loads(path.read_bytes())
    assert d["projects"]["site"]["use"] == ["wp", "nginx"]
    assert "description" not in d["projects"]["site"]
    assert d["hosts"]["prod-host"] == {"ssh_alias": "prod-debug"}


def test_add_server_skips_template_already_on_host(
    root: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],  # noqa: F811
) -> None:  # fmt: skip
    config.ensure_layout(root)
    d = with_templates()
    d["hosts"]["prod-host"]["use"] = ["nginx"]
    path = config.policy_path(root)
    config.atomic_write(path, dump(d))
    argv = ["add-server", "site", "--host", "prod-host", "--use", "wp,nginx",
            "--var", "project_dir=/x", "--description", ""]  # fmt: skip
    assert run(monkeypatch, argv, "y\n") == cli.EXIT_OK
    assert json.loads(path.read_bytes())["projects"]["site"]["use"] == ["wp"]
    assert "nginx" in capsys.readouterr().out  # noted as skipped


def test_add_server_alias_on_existing_host_is_usage_error(
    env: tuple[Path, bytes], monkeypatch: pytest.MonkeyPatch
) -> None:
    path, old = env
    argv = ["add-server", "site", "--host", "prod-host", "--alias", "other"]
    assert run(monkeypatch, argv, "y\n") == cli.EXIT_INVALID_POLICY
    assert path.read_bytes() == old


def test_add_server_requires_tty(
    env: tuple[Path, bytes], monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:  # fmt: skip
    path, old = env
    monkeypatch.setattr("sys.stdin", FakeTTY("y\n"))
    monkeypatch.setattr(FakeTTY, "isatty", lambda self: False)
    assert cli.main(FULL) == cli.EXIT_DENIED
    assert "interactive terminal" in capsys.readouterr().err
    assert path.read_bytes() == old


@pytest.mark.parametrize("answer", ["n\n", "\n", ""])
def test_add_server_not_confirmed_changes_nothing(
    env: tuple[Path, bytes], monkeypatch: pytest.MonkeyPatch, answer: str
) -> None:
    path, old = env
    assert run(monkeypatch, FULL, answer) == cli.EXIT_OPERATIONAL
    assert path.read_bytes() == old and backups(path) == []


def test_add_server_eof_mid_prompts(
    env: tuple[Path, bytes], monkeypatch: pytest.MonkeyPatch
) -> None:
    path, old = env
    assert run(monkeypatch, ["add-server", "site"], "new-host\n") == cli.EXIT_OPERATIONAL
    assert path.read_bytes() == old


def test_add_server_empty_required_answer(
    env: tuple[Path, bytes], monkeypatch: pytest.MonkeyPatch
) -> None:
    path, old = env
    argv = ["add-server", "site", "--host", "prod-host", "--use", "wp"]
    assert run(monkeypatch, argv, "\n") == cli.EXIT_OPERATIONAL  # empty project_dir
    assert path.read_bytes() == old


@pytest.mark.parametrize("pid", ["prod", "-bad", "a b", "x" * 65])
def test_add_server_existing_or_invalid_project_id(
    env: tuple[Path, bytes], monkeypatch: pytest.MonkeyPatch, pid: str,
    capsys: pytest.CaptureFixture[str],
) -> None:  # fmt: skip
    path, old = env
    # no answers on stdin: refused before any prompt (an EOF would be EXIT_OPERATIONAL)
    assert run(monkeypatch, ["add-server", "--", pid], "") == cli.EXIT_INVALID_POLICY
    assert path.read_bytes() == old
    assert capsys.readouterr().out == ""  # no prompt shown


@pytest.mark.parametrize("var", ["project_dir=/srv/x\n", "nope=1", "project_dir", "project_dir=-x"])
def test_add_server_invalid_var(
    env: tuple[Path, bytes], monkeypatch: pytest.MonkeyPatch, var: str
) -> None:
    path, old = env
    argv = [a if a != "project_dir=/srv/site" else var for a in FULL]
    assert run(monkeypatch, argv, "y\n") == cli.EXIT_INVALID_POLICY
    assert path.read_bytes() == old and backups(path) == []


def test_add_server_unknown_template(
    env: tuple[Path, bytes], monkeypatch: pytest.MonkeyPatch
) -> None:
    path, old = env
    argv = [a if a != "wp" else "nope" for a in FULL]
    assert run(monkeypatch, argv, "y\n") == cli.EXIT_INVALID_POLICY
    assert path.read_bytes() == old


def test_add_server_preview_escapes_text(
    env: tuple[Path, bytes], monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:  # fmt: skip
    argv = [a if a != "New site" else "Site ‮ evil" for a in FULL]
    run(monkeypatch, argv, "n\n")
    out = capsys.readouterr().out
    assert "‮" not in out and "\\u202e" in out


def test_add_server_aborts_if_policy_changed_while_waiting(
    env: tuple[Path, bytes], monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:  # fmt: skip
    path, _ = env
    edited = dump({**with_templates(), "parameters": {}})

    class EditingTTY(FakeTTY):
        def readline(self, *a: Any) -> str:
            config.atomic_write(path, edited)
            return "y\n"

    monkeypatch.setattr("sys.stdin", EditingTTY())
    assert cli.main(FULL) == cli.EXIT_OPERATIONAL
    assert "changed" in capsys.readouterr().err
    assert path.read_bytes() == edited and backups(path) == []


def test_add_server_writes_system_policy_through_sudo(
    root: Path, system_policy: Path, sudo_calls: list[list[str]],  # noqa: F811
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:  # fmt: skip
    write_system(system_policy, dump(with_templates()))
    old = system_policy.read_bytes()
    assert run(monkeypatch, FULL, "y\n") == cli.EXIT_OK
    assert "sudo" in capsys.readouterr().out
    assert "site" in policy_mod.parse_policy(system_policy.read_bytes()).servers
    assert stat.S_IMODE(system_policy.stat().st_mode) == 0o644
    [bak] = system_policy.parent.glob("policy.json.bak-*")
    assert bak.read_bytes() == old
    assert not config.policy_path(root).exists()
    assert sudo_calls
    for call in sudo_calls:
        for a in call[1:]:
            if a.startswith("/"):
                assert (a.startswith(("/usr/bin/", "/bin/")) or a == "/dev/null"
                        or Path(a).parent == system_policy.parent), call  # fmt: skip


def test_add_server_system_sudo_failure_changes_nothing(
    root: Path, system_policy: Path, monkeypatch: pytest.MonkeyPatch,  # noqa: F811
    capsys: pytest.CaptureFixture[str],
) -> None:  # fmt: skip
    write_system(system_policy, dump(with_templates()))
    old = system_policy.read_bytes()

    monkeypatch.setattr(privileged, "_run", lambda argv, **kw: (1, b""))
    assert run(monkeypatch, FULL, "y\n") == cli.EXIT_OPERATIONAL
    assert "not changed" in capsys.readouterr().err
    assert system_policy.read_bytes() == old


def test_describe_needs_no_tty_and_hides_alias(
    env: tuple[Path, bytes], monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:  # fmt: skip
    monkeypatch.setattr("sys.stdin", FakeTTY(""))
    monkeypatch.setattr(FakeTTY, "isatty", lambda self: False)
    assert cli.main(["add-server", "--describe"]) == cli.EXIT_OK
    out = capsys.readouterr().out
    assert "prod-host" in out and "wp" in out and "project_dir" in out and "prod" in out
    assert "prod-debug" not in out


@pytest.mark.parametrize(
    "argv",
    [["add-server", "--describe", "site"], ["add-server", "--describe", "--alias", "x"],
     ["add-server", "--describe", "--var", "a=b"], ["add-server"]],
)  # fmt: skip
def test_describe_with_other_args_is_usage_error(
    env: tuple[Path, bytes], monkeypatch: pytest.MonkeyPatch, argv: list[str]
) -> None:
    path, old = env
    monkeypatch.setattr("sys.stdin", FakeTTY("y\n"))
    with pytest.raises(SystemExit) as e:
        cli.main(argv)
    assert e.value.code == 2
    assert path.read_bytes() == old


def test_describe_invalid_policy(
    root: Path, monkeypatch: pytest.MonkeyPatch,  # noqa: F811
    capsys: pytest.CaptureFixture[str],
) -> None:  # fmt: skip
    config.ensure_layout(root)
    config.atomic_write(config.policy_path(root), b'{"version": 2}')
    assert cli.main(["add-server", "--describe"]) == cli.EXIT_INVALID_POLICY
    assert "defaults" in capsys.readouterr().err


def list_env(root: Path) -> Path:  # noqa: F811
    from tests.test_policy import list_template

    config.ensure_layout(root)
    path = config.policy_path(root)
    config.atomic_write(path, dump(list_template()))
    return path


def test_add_server_list_var_from_option(
    root: Path,
    monkeypatch: pytest.MonkeyPatch,  # noqa: F811
) -> None:
    path = list_env(root)
    argv = ["add-server", "site", "--host", "prod-host", "--use", "docker",
            "--var", "containers=web, db", "--description", ""]  # fmt: skip
    assert run(monkeypatch, argv, "y\n") == cli.EXIT_OK
    assert json.loads(path.read_bytes())["projects"]["site"]["vars"] == {
        "containers": ["web", "db"]
    }


def test_add_server_list_var_prompt(
    root: Path, monkeypatch: pytest.MonkeyPatch,  # noqa: F811
    capsys: pytest.CaptureFixture[str],
) -> None:  # fmt: skip
    path = list_env(root)
    argv = ["add-server", "site", "--host", "prod-host", "--use", "docker", "--description", ""]
    assert run(monkeypatch, argv, "web,db\ny\n") == cli.EXIT_OK
    assert json.loads(path.read_bytes())["projects"]["site"]["vars"]["containers"] == ["web", "db"]
    assert "comma-separated" in capsys.readouterr().out


@pytest.mark.parametrize("bad", ["site\n", "site\r"])
def test_add_server_rejects_newline_in_ids(
    env: tuple[Path, bytes], monkeypatch: pytest.MonkeyPatch, bad: str
) -> None:
    path, old = env
    assert run(monkeypatch, ["add-server", "--", bad], "") == cli.EXIT_INVALID_POLICY
    argv = [a if a != "new-host" else bad for a in FULL]
    assert run(monkeypatch, argv, "") == cli.EXIT_INVALID_POLICY
    assert path.read_bytes() == old
