# Evidence

Found with `mcp__waycontext__search_code` (CLI proposals, policy loading) plus `sed`/`grep` to
read whole files and the spec (markdown, not indexed).

- `src/wayguard/cli.py::build_parser` / `_cmd_proposals`: `proposals` has only
  `list|show|dismiss|mark-done`. Errors map to exit codes `EXIT_DENIED` (bad/unknown id) and
  `EXIT_OPERATIONAL` (terminal state).
- `src/wayguard/proposals.py`: a proposal holds free text only (`server_id`, `goal`, `reason`,
  `suggested_action_summary`). Module contract: "Nothing here reads a proposal as policy".
  `set_status` is CLI-only. Spec REQ-012 / AC-011: proposals are inert, `propose_action`
  leaves the policy unchanged. So `approve` cannot derive an action from proposal text; the
  action JSON must come from the human (user decision: Claude generates a command that the
  user reviews and runs in their own terminal).
- `src/wayguard/policy.py`: v2 schema. Actions live in `templates.<t>.actions`,
  `hosts.<h>.actions` and `projects.<p>.actions`; `parse_policy(bytes)` fully validates
  (duplicate JSON keys rejected, duplicate action ids across sources rejected).
- `src/wayguard/config.py`: `policy_path(root)`, `check_policy_file` (symlink inside root,
  owner, not group/other writable, returns resolved path), `atomic_write` (mode 0600).
  `cli._cmd_init` already keeps a `policy.json.bak-<UTC stamp>` backup before overwriting.
- `src/wayguard/doctor.py::run_doctor`: prints `policy: valid (N server(s))` but never the
  policy path. CON-006 forbids printing key material, ssh config, `ssh -G` output or aliases;
  the local policy path is none of these.
- The MCP server never reloads the policy
  (`tests/test_mcp_server.py::test_policy_lifecycle_no_hot_reload`), so `approve` must tell
  the user to restart the MCP client. Hot reload is out of scope.
- Boundary: Claude's Bash tool has no TTY. Requiring an interactive y/N confirmation on a TTY
  (no `--yes` flag) keeps approval with a human even though Claude can run shell commands.
