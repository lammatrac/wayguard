import stat
from pathlib import Path

import pytest

from tests.conftest import write_system
from tests.test_policy import dump, good
from wayguard import cli, config, doctor


def fake_ssh(tmp_path: Path, body: str = "exit 0") -> str:
    p = tmp_path / "bin" / "ssh"
    p.parent.mkdir(exist_ok=True)
    p.write_text("#!/bin/sh\n" + body + "\n")
    p.chmod(p.stat().st_mode | stat.S_IXUSR)
    return str(p)


def make_root(tmp_path: Path, data: bytes | None = None) -> Path:
    root = tmp_path / "cfg"
    config.ensure_layout(root)
    config.atomic_write(config.policy_path(root), data if data is not None else dump(good()))
    return root


def run(root: Path, ssh: str | None, lines: list[str]) -> int:
    return doctor.run_doctor(root, ssh_candidates=[ssh] if ssh else [], out=lines.append)


def test_all_ok(tmp_path: Path) -> None:
    lines: list[str] = []
    assert run(make_root(tmp_path), fake_ssh(tmp_path), lines) == 0
    text = "\n".join(lines)
    assert "python" in text and "policy: valid" in text
    assert "prod-debug" not in text  # aliases are never printed
    assert "resolvable: yes" in text


def test_ssh_g_output_never_printed(tmp_path: Path) -> None:
    ssh = fake_ssh(tmp_path, 'echo "identityfile /SECRET/KEY hostname 10.9.8.7"; '
                   'echo "SECRETERR" >&2; exit 0')  # fmt: skip
    lines: list[str] = []
    run(make_root(tmp_path), ssh, lines)
    text = "\n".join(lines)
    assert "SECRET" not in text and "10.9.8.7" not in text


def test_ssh_g_argv_is_minimal_and_failure_reported(tmp_path: Path) -> None:
    log = tmp_path / "argv.log"
    ssh = fake_ssh(tmp_path, f'echo "$@" > {log}; env > {log}.env; exit 255')
    lines: list[str] = []
    run(make_root(tmp_path), ssh, lines)
    assert log.read_text().split() == ["-G", "--", "prod-debug"]
    assert "resolvable: no" in "\n".join(lines)
    env = (tmp_path / "argv.log.env").read_text()
    assert "PATH=/usr/bin:/bin" in env and "LANG=C.UTF-8" in env


def test_no_trusted_ssh_fails(tmp_path: Path) -> None:
    lines: list[str] = []
    assert run(make_root(tmp_path), None, lines) == 4
    assert any("ssh" in line and "FAIL" in line for line in lines)


def test_invalid_policy_exit_2(tmp_path: Path) -> None:
    lines: list[str] = []
    assert run(make_root(tmp_path, b"{}"), fake_ssh(tmp_path), lines) == 2


def test_unsafe_policy_mode_exit_3(tmp_path: Path) -> None:
    root = make_root(tmp_path)
    config.policy_path(root).chmod(0o666)
    lines: list[str] = []
    assert run(root, fake_ssh(tmp_path), lines) == 3
    assert any("mode" in line and "FAIL" in line for line in lines)


def test_missing_root_reports_and_fails(tmp_path: Path) -> None:
    lines: list[str] = []
    assert run(tmp_path / "nope", fake_ssh(tmp_path), lines) != 0


@pytest.mark.parametrize("data", [None, b"{}"])
def test_prints_policy_path(tmp_path: Path, data: bytes | None) -> None:
    root = make_root(tmp_path, data)
    lines: list[str] = []
    run(root, fake_ssh(tmp_path), lines)
    assert f"info policy file: {config.policy_path(root)} (user-owned)" in lines
    assert any(line.startswith("WARN policy owner") and "install-system" in line for line in lines)


def test_prints_policy_path_when_missing(tmp_path: Path) -> None:
    lines: list[str] = []
    run(tmp_path / "nope", fake_ssh(tmp_path), lines)
    assert f"info policy file: {tmp_path / 'nope' / 'policy.json'} (user-owned)" in lines


def test_cli_doctor_wired(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = make_root(tmp_path)
    monkeypatch.setattr(cli, "default_root", lambda: root)
    monkeypatch.setattr(doctor, "TRUSTED_SSH_PATHS", (fake_ssh(tmp_path),))
    assert cli.main(["doctor"]) == 0


def test_system_policy_reported_and_user_policy_not_required(
    tmp_path: Path, system_policy: Path
) -> None:
    root = tmp_path / "cfg"
    config.ensure_layout(root)  # no user policy.json
    write_system(system_policy, dump(good()))
    lines: list[str] = []
    assert run(root, fake_ssh(tmp_path), lines) == 0
    assert f"info policy file: {system_policy} (root-owned system policy)" in lines
    assert not any(line.startswith("WARN policy owner") for line in lines)
    assert not any("policy.json" in line and "FAIL" in line for line in lines)


def test_system_policy_unsafe_fails(tmp_path: Path, system_policy: Path) -> None:
    root = tmp_path / "cfg"
    config.ensure_layout(root)
    write_system(system_policy, dump(good()), 0o666)
    lines: list[str] = []
    assert run(root, fake_ssh(tmp_path), lines) == 3


def test_warns_when_wayguard_code_is_writable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lines: list[str] = []
    monkeypatch.setattr(doctor, "_writable_code_dir", lambda: tmp_path)
    run(make_root(tmp_path), fake_ssh(tmp_path), lines)
    assert any(line.startswith("WARN install") and str(tmp_path) in line for line in lines)
    lines.clear()
    monkeypatch.setattr(doctor, "_writable_code_dir", lambda: None)
    run(make_root(tmp_path), fake_ssh(tmp_path), lines)
    assert not any(line.startswith("WARN install") for line in lines)
