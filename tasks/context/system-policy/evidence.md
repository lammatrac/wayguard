# Evidence

Read with `sed`/`grep` (files already located in the previous task; see
`../proposals-approve/evidence.md`).

- `src/wayguard/config.py::check_policy_file` requires the policy to be owned by the current
  UID. With a user-owned file in a user-owned directory, every process of that user (any AI
  agent) can rewrite or replace it. Hooks and deny rules cannot change that.
- `src/wayguard/policy.py::load_policy` was the only loader; `cli._cmd_approve` and
  `doctor` resolved the path themselves. All now go through `config.policy_file` /
  `config.active_policy_path`.
- `src/wayguard/claude_guard.py`: the hook matched `Bash` only and denied remote-shell
  commands; deny rules covered ssh/scp/sftp/sshpass. `status()` matched entries by matcher,
  so a matcher change makes old installs report "hook missing" (reinstall needed).
- `command.child_env()` gives a minimal env (`PATH=/usr/bin:/bin`); reused for sudo.
- `scripts/check_static_safety.py` forbids `shell=True`, `os.system`, `os.popen`, `eval`,
  `exec`; argv-list `subprocess.run` is allowed.
- Observed during implementation: the Claude Code hook runs from this repo's editable
  install, so code edits changed the live guard immediately (it refused one of my commands
  that named the config dir). This confirms WayGuard's code must not be user-writable for the
  guard to be trustworthy; `doctor` now warns about it.
- This machine has `/usr/bin/{sudo,install,cp,mv,rm}`.
