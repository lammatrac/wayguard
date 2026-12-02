# Arbitrary log time range: plan

Scope (user decision): journalctl and docker logs only; absolute + relative times.
Evidence: `evidence.md`. No engine change.

1. Tests first (`tests/test_policy.py`):
   - Starter defines shared `journal_time` and `docker_time` string parameters; table of
     accepted and rejected values through `validation.validate_request` on the starter.
   - New actions `service_journal_range` and `journal_errors_range` (host-basics) expand to
     `journalctl ... --since {since} --until {until}` with a 256 KiB output cap.
   - `docker_logs_window` uses `docker_time` and still accepts every old slice value.
   - Update `test_starter_expands_to_v1_commands` non-v1 set.
2. `examples/policy.starter.json`: add the two shared parameters, replace
   `slice_since`/`slice_until`, add the two journal range actions.
3. README: starter notes (formats, timezone, head truncation, narrow the range).
4. Gate: `uv run pytest -q && uv run ruff check . && uv run ruff format --check . && uv run mypy src`.
