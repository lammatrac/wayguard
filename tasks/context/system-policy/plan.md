# Root-owned system policy + Claude Code config guard: plan

User decision: protect the policy from every AI agent by making it root-owned
(`/etc/wayguard/policy.json`, changed only through sudo), and extend the Claude Code guard.

Why root ownership: agents run as the user, and the user can write a user-owned
`~/.config/wayguard/policy.json` and its directory. Hooks and deny rules only filter one
client's tool calls. A file the user cannot write is the only control that holds for all
agents.

## Design

- `config`: `SYSTEM_POLICY_PATH = /etc/wayguard/policy.json`. System mode applies when
  `/etc/wayguard` exists (fail closed: a missing system policy then denies everything, it
  never falls back to the user file). System check: not a symlink, regular file, owned by
  root (uid 0), not group/other writable, and every ancestor directory up to `/` owned by root
  and not group/other writable. `policy_file(root)` returns the checked active path.
  Test seams: `SYSTEM_POLICY_PATH`, `SYSTEM_OWNER_UID`, `SYSTEM_TRUST_ROOT` (module
  constants; nothing reads them from env, policy or MCP input). `tests/conftest.py` points
  the system path to a missing tmp path for every test, so a real `/etc/wayguard` on the dev
  machine never leaks into tests.
- `privileged` (new module): writes the system policy with sudo, running only fixed system
  binaries (`sudo`, `install`, `tee`, `cat`, `chmod`, `cp`, `mv`, `rm` from `/usr/bin` or
  `/bin`), never WayGuard code as root. Root never opens a user-controlled path (a first
  version had root `install` a user-owned temp file: symlink-swap → root file read; fixed
  after security review). Steps: back up (`cp -p`), `install -m 600 /dev/null` to create
  `/etc/wayguard/.policy.json.new` root-only, `tee` the bytes from stdin into it, `cat` it
  back and compare, `chmod 644`, `mv -f` into place. Any failure removes the staged file
  and leaves the live file unchanged.
- `cli`:
  - `proposals approve`: in system mode the write goes through `privileged`; sudo asks for
    the password on the terminal.
  - `policy install-system` (new): TTY + y/N; validates the user policy, creates
    `/etc/wayguard` (root, 0755), installs the policy, renames the user file to
    `policy.json.moved-to-system-<stamp>`.
  - `init`: in system mode it does not write a user policy.
- `doctor`: shows the active policy file and mode. In user mode it warns that any agent
  running as the user can change the policy and suggests `policy install-system`. It warns
  when WayGuard's own code is writable by the user. Mode checks skip the user policy in
  system mode.
- `claude_guard`:
  - Deny rules `Edit(~/.config/wayguard/**)`, `Edit(//etc/wayguard/**)`,
    `Edit(~/.claude/settings.json)` (the guard itself lives there).
  - Hook matcher `Bash|Edit|Write|MultiEdit|NotebookEdit`. File tools are refused under
    the WayGuard dirs and on Claude's settings.json. Bash is refused when it names those
    paths or runs a human-only `wayguard-mcp` subcommand: `proposals approve|dismiss|mark-done`,
    `policy install-system`, `init`, `claude-guard install|uninstall`, `audit prune`.
  - `status` reports the hook as missing for old installs (old matcher), so users reinstall.

## Tests first

`test_config.py` (system checks), `test_cli_phase5.py` (approve in system mode with a fake
sudo runner; install-system), `test_doctor.py`, `test_claude_guard.py`, `test_policy.py`
(load uses the system path).

Gate: `uv run pytest -q && uv run ruff check . && uv run ruff format --check . && uv run mypy src`
plus `scripts/check_static_safety.py`.

## Limits (to state to the user)

- The Claude Code guard is a text filter; the root-owned file is the boundary.
- WayGuard's code in a user-owned venv can still be changed by an agent; doctor warns,
  and the fix is a root-owned install (separate step).
- Agents can still use the user's SSH keys directly; server-side key restriction remains
  the boundary for remote access (README §1.2).
