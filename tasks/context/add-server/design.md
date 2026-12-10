# `add-server` command: design

## Intent

Adding a server today means `sudoedit /etc/wayguard/policy.json`, hand-writing a host and
project entry, then validating. `add-server` does that in one human-run command: it asks
for what is missing, shows the change, confirms, writes through sudo (system policy) and
validates. The agent's job is to compose the full command for the user to paste; the agent
never runs it.

## Goals

- `wayguard-mcp add-server PROJECT_ID [--host H] [--alias A] [--host-description D]
  [--description D] [--use T1,T2] [--var K=V ...]` adds one project, and its host if the
  host does not exist yet.
- Any value not given as an option is asked for interactively; given values are not asked.
- `wayguard-mcp add-server --describe`: read-only listing the agent may run, so it can
  compose the command without reading `/etc/wayguard/`.

## Non-goals

- Adding several servers in one run.
- SSH setup (keys, `~/.ssh/config`, host fingerprints): stays manual (README 3.3-3.4).
- Restarting the agent: the command prints the reminder, as `proposals approve` does.
- Editing or removing existing hosts/projects; adding actions (that is `proposals approve`).

## Anti-goals

- The agent can add a server, or learn SSH aliases / real hostnames, through this feature.
- A partially written or invalid policy.

## Behaviour

1. Refuse unless stdin is a TTY (same gate as `_cmd_approve`). `--describe` has no gate.
2. Resolve the policy with `config.policy_file`, as `_cmd_approve` does (system or user).
3. Project id must be a valid identifier and not already exist.
4. Host: `--host` or prompt (lists existing host ids). Existing host: reuse it; `--alias`
   given for an existing host is an error (no silent alias change). New host: `--alias`
   or prompt, optional host description.
5. Templates: `--use` or prompt (numbered list of template ids with descriptions; comma
   list of numbers or names). A template already in the host's `use` is skipped with a
   note (the policy rejects listing it twice).
6. Vars: the variables the chosen templates reference (`_var_refs`), minus those already
   provided by template defaults, the host's `vars`, or `--var`, are prompted one by one.
   `--var` keys no chosen template references are an error.
7. Project is added with `"enabled": true`.
8. Pure `policy.add_server(data, ...) -> bytes` builds the new document and runs
   `parse_policy`; any error is listed and nothing is written (`EXIT_INVALID_POLICY`).
9. Preview the added host/project JSON (ASCII-escaped), confirm `[y/N]`, re-check the file
   is unchanged, then write: `privileged.write_system_policy` (sudo) for the system policy,
   backup + `atomic_write` for the user policy. Print backup path, then "restart Claude
   Code (or reconnect the wayguard MCP server) to load the new policy" and the
   `actions list --server PROJECT_ID` command to check.

`--describe` prints host ids with descriptions and which templates they use, template ids
with descriptions and the variables each needs (marking those with a default), and
project ids. Never `ssh_alias` values. Errors if combined with any other argument.

## Guard (`claude_guard.py`)

- `add-server` becomes human-only (HUMAN_ONLY_SUBCOMMANDS and the fallback regex), except
  the exact form `wayguard-mcp add-server --describe` with no other arguments.
- The TTY gate remains the real check; the hook is text matching (as documented).

## Approaches considered

1. Prompts, with options that pre-fill them (chosen): the agent can compose the full
   command; with no options it is fully interactive.
2. Prompts only: the agent can only describe the answers; the user types everything twice.
3. Options only plus confirm: scriptable, but needs the README or agent for every run.

Batch file input (`-f servers.json`) was dropped by the user.

## Calls made by Claude (check these)

- Kept `--describe` as a flag on `add-server` (not a separate subcommand); costs one
  exact-form exception in the guard.
- `--alias` on an existing host is an error rather than updating it.
- New projects are `enabled: true` (the user is confirming them explicitly).
- Works in user-policy mode too, like `proposals approve`.
- Design lives in `tasks/context/add-server/` to match the repo's other task folders.

## Left to the builder

Prompt wording, argparse layout, test file placement (follow `tests/test_cli_phase5.py`),
README section next to 3.6 and the spec command list.
