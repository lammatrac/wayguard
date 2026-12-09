# `proposals approve` and doctor policy path: plan

Evidence: `evidence.md`.

Command:

    wayguard-mcp proposals approve ID (--project P | --host H) --action-id A --action 'JSON'

1. Tests first (`tests/test_cli_phase5.py`, `tests/test_policy.py`, `tests/test_doctor.py`):
   - `policy.add_action(data, kind, target, aid, action_json)` returns new bytes that parse;
     creates `actions` if missing; keeps other content; rejects unknown target, existing id,
     non-object action, and anything `parse_policy` rejects (errors listed).
   - CLI approve on a TTY with "y": policy contains the action, mode 0600, a `.bak-` copy of
     the old bytes exists, proposal is `done`, output says to restart the MCP client.
   - Answer "n"/empty: policy unchanged byte-for-byte, proposal still pending.
   - stdin not a TTY: refused (EXIT_DENIED), nothing changes.
   - Invalid action / invalid JSON / duplicate keys in --action: EXIT_INVALID_POLICY,
     unchanged.
   - Non-pending or unknown proposal: refused before any prompt.
   - Policy changed between read and confirm: aborted, unchanged.
   - doctor prints the policy file path (also when the policy is missing or invalid).
2. `policy.py`: `add_action` (pure: bytes in, bytes out, validates the result).
3. `cli.py`: parser + `_cmd_approve` (TTY gate, preview, confirm, re-check sha, backup,
   atomic write to the resolved path, `set_status(done)`).
4. `doctor.py`: `info policy file: <path>` line.
5. README + spec REQ-014 command list.
6. Gate: `uv run pytest -q && uv run ruff check . && uv run ruff format --check . && uv run mypy src`.
