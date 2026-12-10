# `add-server`: evidence

Design: `design.md` (approved 2026-12-10).

Source: WayContext `search_code` / `get_symbol` on project `wayguard`, plus `grep`/`sed` on
`src/wayguard/cli.py`, `claude_guard.py`, `policy.py` (line lookups after the symbol was
located) and README.md (docs, not indexed).

## Reuse

- `cli._cmd_approve` (`src/wayguard/cli.py:236`): the pattern to copy. TTY gate
  (`sys.stdin.isatty()` -> `EXIT_DENIED`), `config.policy_file(root)` with
  `PolicyPermissionError`, pure edit returning bytes, `PolicyInvalidError.errors` printed ->
  `EXIT_INVALID_POLICY`, ASCII-escaped preview, `_confirm` (`cli.py:229`), re-read and
  compare before writing, `config.uses_system_policy()` -> `privileged.write_system_policy(new)`
  (`src/wayguard/privileged.py:68`) else `.bak-<stamp>` + `config.atomic_write`, restart
  reminder.
- `policy.add_action` (`src/wayguard/policy.py:899`): model for a pure `add_server`:
  `_strict_json`, mutate the dict, `json.dumps(indent=2, ensure_ascii=False) + "\n"`,
  `parse_policy(out)`.
- `policy._var_refs(actions, shared)` (`policy.py:663`): variables a set of raw actions
  references; template default vars are the template's `vars` (`_Template`, `policy.py:453`).
- `cli.build_parser` (`cli.py:35`), dispatch in `cli.main` (`cli.py:375`).

## Guard

- `claude_guard.HUMAN_ONLY_SUBCOMMANDS` (`claude_guard.py:65`) matches leading positional
  words (`_check_human_only`, `claude_guard.py:157`; flags are dropped before matching), so
  `("add-server",)` alone would also block `add-server --describe`: the exception must
  check the full argument list is exactly `["--describe"]`.
- `HUMAN_ONLY_FALLBACK` regex (`claude_guard.py:132`) needs `add-server` too.
- README line 870 lists human-only and read-only subcommands: update.

## Tests

- `tests/test_cli_phase5.py`: `root` fixture, `write_system` (`tests/conftest.py`),
  `good`/`dump` (`tests/test_policy.py`), approve tests at lines 190-418 (TTY, confirm,
  sudo failure, staged copy mismatch, changed-while-waiting) to mirror.
- `tests/test_claude_guard.py` for the hook.

## Deployment note

The live install is root-owned in `/opt/wayguard`; the new command and hook rule apply only
after the user reinstalls there (README "root-owned install") and re-runs
`claude-guard install` if the hook command changed.

## Gate

`uv run pytest -q && uv run ruff check . && uv run ruff format --check . && uv run mypy src`
