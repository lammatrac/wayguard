# `add-server` Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A human-only `wayguard-mcp add-server PROJECT_ID` command that adds one project (and its host if new) to the policy, prompting for anything not given as an option, plus an agent-safe `add-server --describe`.

**Architecture:** Pure functions in `policy.py` (bytes in, bytes/dict out, validated by `parse_policy`); `cli.py` handles prompts, preview, confirm and write, copying `_cmd_approve`; `claude_guard.py` makes `add-server` human-only except the exact `--describe` form.

**Tech Stack:** Python 3.11+, argparse, pytest, ruff, mypy (`uv run`).

**Spec:** `tasks/context/add-server/design.md`. Evidence: `tasks/context/add-server/evidence.md`.

## Global Constraints

- Never print an `ssh_alias` value anywhere in `--describe` output.
- Write only after: TTY check, full `parse_policy` validation, `[y/N]` confirm, and a re-read showing the file unchanged.
- System policy is written only through `privileged.write_system_policy(new)`; user policy via `.bak-<stamp>` + `config.atomic_write` (exactly as `_cmd_approve`).
- Untrusted/user text in the preview is ASCII-escaped (`json.dumps(..., ensure_ascii=True)` / `ascii()`).
- Exit codes: `EXIT_OK` 0, `EXIT_INVALID_POLICY` 2 (also usage errors), `EXIT_DENIED` 3 (no TTY, policy permission), `EXIT_OPERATIONAL` 4 (not confirmed, changed meanwhile, sudo failure, prompt EOF / empty required answer).
- No retry loops on bad prompt answers: an invalid answer ends the command with an error and nothing written.
- Commit steps run only once the user says to commit. Message format: `<git config user.name> - <type>: <sentence>`, no AI attribution; re-index WayContext after each commit.

## Review Focus

1. Ctrl-D / EOF in the middle of prompts → `EXIT_OPERATIONAL`, policy untouched (test in Task 2).
2. Project id already exists, or is an invalid identifier → refused before any prompt (Task 2).
3. Chosen template already in the host's `use` → skipped with a note, not a policy error (Task 1).
4. `--var` with control/bidi characters or an unreferenced key → `EXIT_INVALID_POLICY`, nothing written (Task 1 + Task 2).
5. `add-server --describe newsite.com` or `--describe --alias x` → usage error, and the guard still blocks it (Task 3, Task 4).

---

### Task 1: Pure policy helpers `plan_server` and `add_server`

**Files:**
- Modify: `src/wayguard/policy.py` (after `add_action`, ~line 935)
- Test: `tests/test_policy.py`

**Interfaces:**
- Produces:
  - `@dataclass(frozen=True) class ServerPlan: use: tuple[str, ...]; skipped: tuple[str, ...]; missing_vars: tuple[str, ...]`
  - `plan_server(data: bytes, host_id: str, use: Sequence[str], given_vars: Mapping[str, str], new_host_vars: Mapping[str, str] | None = None) -> ServerPlan` — `skipped` = templates already in the (existing) host's `use`; `missing_vars` = sorted `_var_refs` of the remaining templates' actions minus template `vars` defaults, host `vars` (or `new_host_vars`), and `given_vars`. Raises `PolicyInvalidError` for an unknown template id or a `given_vars` key no remaining template references (`--var NAME: not used by the chosen templates`).
  - `add_server(data: bytes, project_id: str, *, host_id: str, project: Mapping[str, Any], new_host: Mapping[str, Any] | None = None) -> bytes` — adds `hosts[host_id] = new_host` when given (error if the host exists then, or is missing when not given), adds `projects[project_id] = project` (error if it exists), dumps like `add_action`, runs `parse_policy`, raises `PolicyInvalidError`.

- [ ] **Step 1: Write failing tests** (fixture: `good()` plus a template `wp` with action `debug_tail` args `["-n","5","--","${project_dir}/debug.log"]` and template `nginx` with `vars: {"nginx_log": "/var/log/nginx/error.log"}` referencing `${nginx_log}`):
  - `test_add_server_new_host_and_project`: result parses; `servers["site"]` exists with `debug_tail`; other content unchanged.
  - `test_add_server_existing_host`: `new_host=None`, host `prod-host` → parses.
  - `test_add_server_rejects_existing_project` / `_existing_host_with_new_host` / `_unknown_host`: `PolicyInvalidError`.
  - `test_add_server_invalid_var_value`: `vars={"project_dir": "/srv/x‮"}` → `PolicyInvalidError`.
  - `test_plan_server_missing_vars`: `use=["wp","nginx"]`, no vars → `missing_vars == ("project_dir",)` (nginx_log has a default).
  - `test_plan_server_skips_host_templates`: host `use: ["nginx"]`, `use=["wp","nginx"]` → `skipped == ("nginx",)`, `use == ("wp",)`.
  - `test_plan_server_rejects_unknown_template_and_unused_var`.
- [ ] **Step 2:** `uv run pytest tests/test_policy.py -k "add_server or plan_server" -q` → FAIL (not defined).
- [ ] **Step 3:** Implement both in `policy.py`, reusing `_strict_json`, `_var_refs`, `_safe_key`.
- [ ] **Step 4:** Same command → PASS; then full gate.
- [ ] **Step 5:** Commit `feat: add pure policy helpers to plan and add a server`.

### Task 2: `add-server` CLI command

**Files:**
- Modify: `src/wayguard/cli.py` (`build_parser` ~line 80, new `_cmd_add_server` after `_cmd_approve`, dispatch in `main`)
- Test: `tests/test_cli_add_server.py` (new; reuse `root`, `FakeTTY`, `write_system`, `system_policy`/`sudo_calls` fixtures — import from `tests/test_cli_phase5.py` / `tests/conftest.py`)

**Interfaces:**
- Consumes: `policy.plan_server`, `policy.add_server`, `ServerPlan` (Task 1).
- Produces: parser `add-server PROJECT_ID [--host H] [--alias A] [--host-description D] [--description D] [--use T1,T2] [--var K=V]... [--describe]`; `_cmd_add_server(args) -> int`.

Flow (design.md "Behaviour" 1-9): TTY gate → `config.policy_file` → project id identifier + not existing → host (prompt lists existing host ids) → `--alias` on existing host = usage error → alias prompt for new host → templates (numbered list; answer is comma list of numbers or ids) → `plan_server` → note skipped → prompt each `missing_vars` → description prompt only if not given (empty allowed) → `add_server` → preview `{"hosts": {...new only}, "projects": {...}}` ASCII-escaped → `_confirm("Add this server? [y/N] ")` → re-read compare → write (system via sudo with "sudo may ask for your password" line) → print backup, restart reminder, and `wayguard-mcp actions list --server PROJECT_ID`. Prompts use `input()`; `EOFError` → `EXIT_OPERATIONAL`.

- [ ] **Step 1: Write failing tests:**
  - `test_add_server_all_options_writes_user_policy`: all values as options, stdin `"y\n"` → `EXIT_OK`; project parses with the action; one `.bak-`; mode 0600; output has "restart" and `actions list --server site`.
  - `test_add_server_prompts_for_missing`: only `PROJECT_ID`, stdin answers host id, alias, `1`, `/srv/x`, description, `y` → `EXIT_OK`, vars set.
  - `test_add_server_existing_host_no_alias_prompt`: `--host prod-host` → alias never asked (stdin has no alias line).
  - `test_add_server_alias_on_existing_host_is_usage_error` → 2, unchanged.
  - `test_add_server_requires_tty` → `EXIT_DENIED`, unchanged.
  - `test_add_server_not_confirmed` (param `"n\n"`, `"\n"`, `""`) → `EXIT_OPERATIONAL`, unchanged, no backup.
  - `test_add_server_eof_mid_prompts` → `EXIT_OPERATIONAL`, unchanged.
  - `test_add_server_existing_or_invalid_project_id` (`prod`, `-bad`, `a b`) → refused before prompts, unchanged.
  - `test_add_server_invalid_var` (`--var project_dir=$'x‮'`, `--var nope=1`) → `EXIT_INVALID_POLICY`, unchanged.
  - `test_add_server_preview_escapes_text`: description with `‮` → not raw in output.
  - `test_add_server_changed_while_waiting` (mirror approve test) → unchanged-abort.
  - `test_add_server_writes_system_policy_through_sudo` (mirror `test_approve_writes_system_policy_through_sudo`, incl. the sudo-path assertions) and `..._sudo_failure_changes_nothing`.
- [ ] **Step 2:** `uv run pytest tests/test_cli_add_server.py -q` → FAIL.
- [ ] **Step 3:** Implement parser + `_cmd_add_server`.
- [ ] **Step 4:** Tests PASS; full gate.
- [ ] **Step 5:** Commit `feat: add human-only add-server command that adds a host and project to the policy`.

### Task 3: `add-server --describe`

**Files:**
- Modify: `src/wayguard/policy.py`, `src/wayguard/cli.py`
- Test: `tests/test_policy.py`, `tests/test_cli_add_server.py`

**Interfaces:**
- Produces: `describe_policy(data: bytes) -> dict[str, Any]` returning `{"hosts": {id: {"description": str|None, "use": [..]}}, "templates": {id: {"description": str|None, "needs": [var..], "defaults": [var..]}}, "projects": [id..]}` (validates with `parse_policy` first; raises `PolicyInvalidError`). CLI prints it as readable text.

- [ ] **Step 1: Failing tests:**
  - `test_describe_policy_shape`: template `wp` needs `project_dir`; `nginx` defaults `nginx_log`; hosts and projects listed.
  - `test_describe_never_shows_alias`: alias string `prod-debug` absent from `json.dumps(describe_policy(...))` and from CLI output.
  - `test_describe_needs_no_tty`: stdin not a TTY → `EXIT_OK`.
  - `test_describe_with_other_args_is_usage_error`: `["add-server","--describe","site"]` and `["add-server","--describe","--alias","x"]` → 2. (Make `PROJECT_ID` `nargs="?"`; required unless `--describe`.)
  - `test_describe_invalid_policy` → `EXIT_INVALID_POLICY`, errors listed.
- [ ] **Step 2:** Run → FAIL. **Step 3:** Implement. **Step 4:** PASS + gate.
- [ ] **Step 5:** Commit `feat: add read-only add-server --describe listing hosts, templates and their variables`.

### Task 4: Guard, README, spec

**Files:**
- Modify: `src/wayguard/claude_guard.py:65-70, 132-135, 157-165`, `README.md` (quick-start step 2 near line 54, CLI list ~line 433-456, guard paragraph line 870), `docs/specs/wayguard-mcp-v1` REQ-014 command list
- Test: `tests/test_claude_guard.py`

**Interfaces:**
- Consumes: CLI from Tasks 2-3.

- [ ] **Step 1: Failing tests:** add to `HUMAN_ONLY`: `"wayguard-mcp add-server site --alias x"`, `"uv run wayguard-mcp add-server site"`, `"wayguard-mcp add-server --describe site"`, `"wayguard-mcp add-server site --describe"`, `"bash -c 'wayguard-mcp add-server site'"`. Add to `HUMAN_OK`: `"wayguard-mcp add-server --describe"`, `"uv run wayguard-mcp add-server --describe"`.
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Add `("add-server",)` to `HUMAN_ONLY_SUBCOMMANDS`; in `_check_human_only` allow when the args after `wayguard-mcp` are exactly `["--describe"]`; add `add-server` to `HUMAN_ONLY_FALLBACK`.
- [ ] **Step 4:** PASS + gate.
- [ ] **Step 5:** README: a short "Add a server" subsection (SSH steps stay manual; `add-server --describe` for the agent; example full command; restart). Update the human-only / read-only lists. Spec REQ-014 command list.
- [ ] **Step 6:** Commit `feat: make add-server human-only in the Claude hook except --describe and document it`.

### Gate (after Task 4)

`uv run pytest -q && uv run ruff check . && uv run ruff format --check . && uv run mypy src && uv run python scripts/check_static_safety.py`

Then remind the user: the live `/opt/wayguard` install must be updated (README root-owned install) and `claude-guard install` re-run for the new hook rule to apply.
