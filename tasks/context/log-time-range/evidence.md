# Evidence

Found with `grep`/`sed`: the relevant code is in two small Python files, and the change itself
is in a JSON policy file (not indexed).

- `src/wayguard/policy.py::_parse_parameter`: already supports `{"type": "string",
  "max_length", "pattern"}` and checks at load time that the regex compiles.
- `src/wayguard/validation.py::_check_param` (string branch): runs `string_value_violation`
  (no control chars, no leading `-`, no `..` segment, length) and then `re.fullmatch(pattern)`.
  This is enough for a bounded timestamp parameter, so the engine does not change.
- `src/wayguard/ssh_runner.py` output buffer keeps the *head* of the output up to
  `max_output_bytes` / line ceiling and appends a truncation marker. A range action
  therefore shows the start of the range; the agent narrows the range to read further.
- `examples/policy.starter.json`: time windows are fixed enums today (`journal_window`,
  `docker_window`, `slice_since`/`slice_until` capped at 60 minutes).
- `tests/test_policy.py::test_starter_policy_is_valid_and_keeps_v1_limits` pins
  `docker_logs_window` slice enum values; `test_starter_expands_to_v1_commands` pins the set
  of non-v1 actions to `{"docker_logs_window"}`. Both change.
- journalctl (`systemd.time`) accepts `YYYY-MM-DD[ HH:MM[:SS]][ UTC]`, `<n>min ago`,
  `<n>h ago`, `<n>d ago`, `now`. Use `min`, not `m`/`M` (`M` = month).
- docker logs `--since/--until` accept RFC 3339 `YYYY-MM-DDTHH:MM[:SS][Z]` and Go
  durations relative to now (`90m`, `3h`, `0s`). No `Z` means the remote host's local time.
- Text log files (nginx/apache/php-fpm/wordpress) are out of scope (user decision): their
  tools have no time filter and `awk`/`sed` are denylisted.
