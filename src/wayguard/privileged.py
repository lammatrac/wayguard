"""Write the root-owned system policy through sudo.

Only fixed system binaries run as root (``install``, ``tee``, ``cat``, ``chmod``, ``cp``,
``mv``, ``rm`` from ``/usr/bin`` or ``/bin``), never WayGuard's own code: that code may live
in a user-writable venv, and running it as root would hand root to anything that can edit it.
Every argv is a list (``shell=False``).

Root never opens a path the user controls. Every path root touches is a fixed system tool,
``/dev/null``, or a file in the root-owned system directory, so a process running as the
user cannot swap in a symlink and make root read or write something else. The new bytes
reach root on stdin:

1. root creates ``.policy.json.new`` empty, root-only (``install -m 600 /dev/null``);
2. ``tee`` writes the bytes from stdin into it;
3. ``cat`` reads it back and the bytes are compared with what was validated;
4. only then ``chmod 644`` and ``mv`` into place (a rename in the same directory, so readers
   see the old or the new file, never a mix).

sudo asks for the password on the terminal (``/dev/tty``), not on stdin.
"""

from __future__ import annotations

import os
import subprocess
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

from wayguard import command, config

TRUSTED_DIRS: tuple[str, ...] = ("/usr/bin", "/bin")


class PrivilegedError(Exception):
    """A sudo step failed or its result did not check out; the live policy is unchanged."""


def _bin(name: str, dirs: Sequence[str] = TRUSTED_DIRS) -> str:
    for d in dirs:
        path = os.path.join(d, name)
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    raise PrivilegedError(f"no trusted `{name}` binary found")


def _run(
    argv: list[str], *, stdin: bytes | None = None, capture: bool = False
) -> tuple[int, bytes]:
    """Run ``argv``; stdout is discarded unless ``capture``. Returns (exit code, stdout)."""
    r = subprocess.run(
        argv,
        input=stdin,
        stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
        env=command.child_env(),
        check=False,
    )
    return r.returncode, r.stdout or b""


def _sudo(*argv: str, stdin: bytes | None = None, capture: bool = False) -> bytes:
    code, out = _run([_bin("sudo"), *argv], stdin=stdin, capture=capture)
    if code != 0:
        raise PrivilegedError(f"`sudo {os.path.basename(argv[0])}` failed")
    return out


def write_system_policy(new: bytes, *, create_dir: bool = False) -> Path | None:
    """Install ``new`` as ``config.SYSTEM_POLICY_PATH`` (root, 0644); return the backup path.

    Raises ``PrivilegedError``; the live file is then unchanged.
    """
    target = config.SYSTEM_POLICY_PATH
    directory = target.parent
    staged = str(directory / ".policy.json.new")
    owner = str(config.SYSTEM_OWNER_UID)
    install, tee, cat, chmod, cp, mv, rm = (
        _bin(n) for n in ("install", "tee", "cat", "chmod", "cp", "mv", "rm")
    )
    if create_dir:
        _sudo(install, "-d", "-o", owner, "-g", "0", "-m", f"{config.SYSTEM_DIR_MODE:o}",
              str(directory))  # fmt: skip
    backup = None
    if os.path.lexists(target):
        stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
        backup = directory / f"{target.name}.bak-{stamp}"
        _sudo(cp, "-p", str(target), str(backup))
    _sudo(install, "-o", owner, "-g", "0", "-m", "600", "/dev/null", staged)
    try:
        _sudo(tee, staged, stdin=new)
        if _sudo(cat, staged, capture=True) != new:
            raise PrivilegedError("the staged copy did not match what was validated")
        _sudo(chmod, f"{config.SYSTEM_FILE_MODE:o}", staged)
        _sudo(mv, "-f", staged, str(target))
    except PrivilegedError:
        try:
            _sudo(rm, "-f", staged)
        except PrivilegedError:
            pass
        raise
    config.check_system_policy_file(target)
    return backup
