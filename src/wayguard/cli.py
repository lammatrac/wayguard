"""Command-line entry point."""

import argparse
import json
import os
import sys
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from wayguard import __version__, audit, claude_guard, config, doctor, privileged, proposals
from wayguard import policy as policy_mod
from wayguard.config import default_root

EXIT_OK = 0
EXIT_INTERNAL = 1
EXIT_INVALID_POLICY = 2  # argparse usage errors also exit 2 (spec-mandated)
EXIT_DENIED = 3
EXIT_OPERATIONAL = 4

SAMPLE_POLICY = b"""{
  "version": 2,
  "defaults": {
    "decision": "deny",
    "timeout_seconds": 15,
    "max_output_bytes": 32768,
    "max_concurrent_actions": 2
  },
  "hosts": {},
  "projects": {}
}
"""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wayguard-mcp",
        description="Read-only, policy-gated SSH diagnostics exposed over MCP (stdio).",
    )
    parser.add_argument("--version", action="version", version=f"wayguard-mcp {__version__}")
    sub = parser.add_subparsers(dest="command")

    init = sub.add_parser("init", help="create the config layout and a sample policy")
    init.add_argument("--force", action="store_true", help="overwrite policy (keeps a backup)")
    init.add_argument("--no-claude-guard", action="store_true",
                      help="do not block direct ssh in Claude Code settings")  # fmt: skip

    guard = sub.add_parser("claude-guard", help="block direct ssh in Claude Code (settings.json)")
    guard_sub = guard.add_subparsers(dest="guard_command", required=True)
    guard_sub.add_parser("install", help="add the PreToolUse hook and deny rules (idempotent)")
    guard_sub.add_parser("uninstall", help="remove what install added")
    guard_sub.add_parser("status", help="report whether the guard is installed")

    hk = sub.add_parser("hook", help="agent hook entry points (called by the agent, not you)")
    hk.add_argument("hook_name", choices=[claude_guard.HOOK_SUBCOMMAND])

    pol = sub.add_parser("policy", help="policy tools")
    pol_sub = pol.add_subparsers(dest="policy_command", required=True)
    pol_sub.add_parser("validate", help="validate the policy offline")
    pol_sub.add_parser(
        "install-system",
        help=f"move your policy to {config.SYSTEM_POLICY_PATH} (root-owned; changes need sudo)",
    )

    act = sub.add_parser("actions", help="action tools")
    act_sub = act.add_subparsers(dest="actions_command", required=True)
    lst = act_sub.add_parser("list", help="list configured actions (no ssh aliases shown)")
    lst.add_argument("--server", metavar="ID", default=None)

    sub.add_parser("doctor", help="check python, ssh, paths, modes, policy (offline)")
    sub.add_parser("serve", help="run the MCP server on stdio")

    aud = sub.add_parser("audit", help="audit log tools")
    aud_sub = aud.add_subparsers(dest="audit_command", required=True)
    tl = aud_sub.add_parser("tail", help="print the last audit lines")
    tl.add_argument("--limit", type=_positive_int, default=20, metavar="N")
    pr = aud_sub.add_parser("prune", help="delete audit lines older than DAYS")
    pr.add_argument("--older-than", type=_positive_int, required=True, metavar="DAYS")

    prop = sub.add_parser("proposals", help="review action proposals (human only)")
    prop_sub = prop.add_subparsers(dest="proposals_command", required=True)
    pl = prop_sub.add_parser("list", help="list pending proposals")
    pl.add_argument("--all", action="store_true", help="include dismissed and done")
    for name, helptext in (
        ("show", "show one proposal"),
        ("dismiss", "mark a pending proposal dismissed (terminal)"),
        ("mark-done", "mark a pending proposal done (terminal)"),
    ):
        pp = prop_sub.add_parser(name, help=helptext)
        pp.add_argument("id", metavar="ID")
    ap = prop_sub.add_parser(
        "approve",
        help="add an action you wrote to the policy and mark the proposal done "
        "(asks for confirmation; needs an interactive terminal)",
    )
    ap.add_argument("id", metavar="ID")
    target = ap.add_mutually_exclusive_group(required=True)
    target.add_argument("--project", metavar="PROJECT", help="add to projects.PROJECT.actions")
    target.add_argument("--host", metavar="HOST", help="add to hosts.HOST.actions")
    ap.add_argument("--action-id", required=True, metavar="ACTION_ID")
    ap.add_argument("--action", required=True, metavar="JSON", help="the action as a JSON object")

    add = sub.add_parser(
        "add-server",
        help="add a project (and its host if new) to the policy; asks for anything not given "
        "(asks for confirmation; needs an interactive terminal)",
    )
    add.add_argument("project_id", metavar="PROJECT_ID", nargs="?")
    add.add_argument("--describe", action="store_true",
                     help="list hosts, templates and the variables they need, then exit "
                          "(read-only; no ssh aliases shown)")  # fmt: skip
    add.add_argument("--host", metavar="HOST", help="host id (existing, or new)")
    add.add_argument("--alias", metavar="ALIAS", help="ssh alias, for a new host only")
    add.add_argument("--host-description", metavar="TEXT", help="for a new host only")
    add.add_argument("--description", metavar="TEXT", help="project description")
    add.add_argument("--use", metavar="T1,T2", help="template ids, comma-separated")
    add.add_argument("--var", action="append", default=[], metavar="NAME=VALUE",
                     help="a project variable (repeatable)")  # fmt: skip
    return parser


def _positive_int(value: str) -> int:
    try:
        n = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("must be an integer >= 1") from None
    if n < 1:
        raise argparse.ArgumentTypeError("must be an integer >= 1")
    return n


def _err(msg: str) -> None:
    print(msg, file=sys.stderr)


def _install_claude_guard() -> int:
    if not claude_guard.claude_dir().is_dir():
        print("Claude Code not detected; skipped the direct-ssh guard "
              "(run `wayguard-mcp claude-guard install` after installing it)")  # fmt: skip
        return EXIT_OK
    return _cmd_claude_guard("install")


def _cmd_claude_guard(cmd: str) -> int:
    path = claude_guard.settings_path()
    try:
        if cmd == "status":
            st = claude_guard.status(path)
            if st.ok:
                print(f"claude guard: installed in {path}")
                return EXIT_OK
            if not st.hook:
                print("claude guard: hook missing")
            elif not st.current_path:
                print("claude guard: hook points at another wayguard install")
            for rule in st.missing_rules:
                print(f"claude guard: deny rule missing: {rule}")
            print("run `wayguard-mcp claude-guard install`")
            return EXIT_DENIED
        change = (claude_guard.install if cmd == "install" else claude_guard.uninstall)(path)
    except claude_guard.GuardConfigError as e:
        _err(f"claude guard: {e}")
        return EXIT_OPERATIONAL
    verb = "installed in" if cmd == "install" else "removed from"
    print(f"claude guard: {verb} {path}" if change.changed
          else f"claude guard: {path} already up to date")  # fmt: skip
    if change.backup is not None:
        print(f"claude guard: previous settings saved to {change.backup}")
    if change.changed:
        print("claude guard: restart Claude Code sessions to apply")
    return EXIT_OK


def _cmd_init(force: bool, guard: bool) -> int:
    root = default_root()
    config.ensure_layout(root)
    guard_code = _install_claude_guard() if guard else EXIT_OK
    if config.uses_system_policy():
        print(f"initialized {root}; the system policy {config.SYSTEM_POLICY_PATH} is in use, "
              "so no user policy was written")  # fmt: skip
        return guard_code
    path = config.policy_path(root)
    if path.exists() or path.is_symlink():
        if not force:
            _err("policy already exists; use --force to overwrite (a backup is kept)")
            return EXIT_OPERATIONAL
        stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
        config.atomic_write(path.with_name(f"policy.json.bak-{stamp}"), path.read_bytes())
    config.atomic_write(path, SAMPLE_POLICY)
    print(f"initialized {root}")
    return guard_code


def _load() -> tuple[policy_mod.Policy | None, int]:
    try:
        return policy_mod.load_policy(default_root()), EXIT_OK
    except config.PolicyPermissionError as e:
        _err(f"policy refused: {e}")
        return None, EXIT_DENIED
    except policy_mod.PolicyInvalidError as e:
        _err("policy invalid:")
        for line in e.errors:
            _err(f"  {line}")
        return None, EXIT_INVALID_POLICY


def _cmd_validate() -> int:
    pol, code = _load()
    if pol is None:
        return code
    n = sum(len(s.actions) for s in pol.servers.values())
    hosts = len({s.ssh_alias for s in pol.servers.values()})
    print(f"policy valid: {len(pol.servers)} project(s) on {hosts} host(s), {n} action(s)")
    return EXIT_OK


def _cmd_actions_list(server: str | None) -> int:
    pol, code = _load()
    if pol is None:
        return code
    if server is not None and server not in pol.servers:
        _err("unknown server")
        return EXIT_DENIED
    for sid, s in pol.servers.items():
        if server is not None and sid != server:
            continue
        for aid, a in s.actions.items():
            flag = "" if s.enabled else " [disabled]"
            print(f"{sid}/{aid}{flag}: {a.description}")
            print(f"  timeout={a.timeout_seconds}s max_output={a.max_output_bytes}B")
            for p in a.parameters.values():
                print(f"  param {p.name}: {p.type}")
    return EXIT_OK


def _cmd_audit(args: argparse.Namespace) -> int:
    root = default_root()
    if args.audit_command == "tail":
        for line in audit.tail(root, args.limit):
            print(line)
        return EXIT_OK
    print(audit.prune(root, older_than_days=args.older_than))
    return EXIT_OK


def _confirm(prompt: str) -> bool:
    try:
        return input(prompt).strip().lower() in ("y", "yes")
    except EOFError:
        return False


def _write_policy(resolved: Path, old: bytes, new: bytes) -> Path | None:
    """Replace the policy (system via sudo, else backup + atomic write); None on sudo failure."""
    if config.uses_system_policy():
        print("the system policy is root-owned: sudo may ask for your password")
        try:
            return privileged.write_system_policy(new)
        except privileged.PrivilegedError as e:
            _err(f"system policy not changed: {e}")
            return None
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
    backup = resolved.with_name(f"{resolved.name}.bak-{stamp}")
    config.atomic_write(backup, old)
    config.atomic_write(resolved, new)
    return backup


def _cmd_approve(args: argparse.Namespace) -> int:
    """Human-only: the TTY check and prompt keep an agent's shell (no TTY) from approving."""
    if not sys.stdin.isatty():
        _err("approve needs an interactive terminal; run it yourself and confirm the prompt")
        return EXIT_DENIED
    root = default_root()
    prop = proposals.get_proposal(root, args.id)
    if prop.get("status") != "pending":
        raise proposals.ProposalStateError("proposal is already in a terminal state")
    kind: Literal["project", "host"] = "project" if args.project is not None else "host"
    target = args.project if args.project is not None else args.host
    try:
        resolved = config.policy_file(root)
    except config.PolicyPermissionError as e:
        _err(f"policy refused: {e}")
        return EXIT_DENIED
    old = resolved.read_bytes()
    try:
        new = policy_mod.add_action(old, kind, target, args.action_id, args.action)
    except policy_mod.PolicyInvalidError as e:
        _err("policy invalid after this change; nothing written:")
        for line in e.errors:
            _err(f"  {line}")
        return EXIT_INVALID_POLICY
    action = json.loads(args.action)  # already validated by add_action
    # Proposal fields are agent-written and the action may be agent-drafted: show them
    # escaped (repr / ASCII-only JSON) so newlines, control or bidi characters cannot
    # fake lines of this prompt.
    print(f"proposal {args.id}, text written by the agent (untrusted, shown escaped):")
    print(f"  server: {ascii(prop.get('server_id'))}")
    print(f"  goal: {ascii(prop.get('goal'))}")
    print(f"add action {ascii(args.action_id)} to {kind} {ascii(target)} in {resolved}:")
    print(json.dumps(action, indent=2, ensure_ascii=True))
    print("the policy validates with this change.")
    if not _confirm("Add this action and mark the proposal done? [y/N] "):
        _err("not confirmed; nothing written")
        return EXIT_OPERATIONAL
    if resolved.read_bytes() != old:
        _err("policy changed while waiting for confirmation; nothing written, run again")
        return EXIT_OPERATIONAL
    backup = _write_policy(resolved, old, new)
    if backup is None:
        return EXIT_OPERATIONAL
    print(f"policy updated (previous version saved to {backup})")
    try:
        proposals.set_status(root, args.id, "done")
    except (proposals.ProposalStateError, proposals.ProposalNotFoundError):
        _err("action added, but the proposal changed meanwhile and was not marked done")
        return EXIT_OPERATIONAL
    print(f"{args.id}: done")
    print("restart Claude Code (or reconnect the wayguard MCP server) to load the new policy")
    return EXIT_OK


def _cmd_describe() -> int:
    """Read-only overview for composing an add-server command (safe for an agent)."""
    try:
        resolved = config.policy_file(default_root())
    except config.PolicyPermissionError as e:
        _err(f"policy refused: {e}")
        return EXIT_DENIED
    try:
        info = policy_mod.describe_policy(resolved.read_bytes())
    except policy_mod.PolicyInvalidError as e:
        _err("policy invalid:")
        for line in e.errors:
            _err(f"  {line}")
        return EXIT_INVALID_POLICY
    print("hosts (use --host ID; a new id also needs --alias):")
    for hid, h in info["hosts"].items():
        uses = f" [uses: {', '.join(_shown(t) for t in h['use'])}]" if h["use"] else ""
        desc = f" - {_shown(h['description'])}" if h["description"] else ""
        print(f"  {_shown(hid)}{desc}{uses}")
    print("templates (use --use T1,T2; give each needed variable with --var NAME=VALUE):")
    for tid, t in info["templates"].items():
        desc = f" - {_shown(t['description'])}" if t["description"] else ""
        print(f"  {_shown(tid)}{desc}")
        needs = [f"{n} (list: a,b)" if n in t["lists"] else n for n in t["needs"]]
        print(f"      needs: {', '.join(needs) or '-'}")
        if t["defaults"]:
            print(f"      has defaults (override with --var): {', '.join(t['defaults'])}")
    print("existing projects (PROJECT_ID must be new): "
          + (", ".join(_shown(p) for p in info["projects"]) or "none"))  # fmt: skip
    return EXIT_OK


class _NoAnswer(Exception):
    """A prompt got end-of-input, or an empty answer where one is required."""


def _ask(prompt: str, *, required: bool = True) -> str:
    try:
        answer = input(prompt).strip()
    except EOFError:
        raise _NoAnswer("no answer (end of input)") from None
    if required and not answer:
        raise _NoAnswer("an answer is required")
    return answer


def _invalid(errors: list[str]) -> int:
    _err("not added; nothing written:")
    for line in errors:
        _err(f"  {line}")
    return EXIT_INVALID_POLICY


def _parse_var_options(items: list[str]) -> dict[str, str] | list[str]:
    """`--var NAME=VALUE` options as a dict, or a list of errors."""
    out: dict[str, str] = {}
    for item in items:
        name, sep, value = item.partition("=")
        if not sep or not name:
            return [f"--var {ascii(item)}: expected NAME=VALUE"]
        if name in out:
            return [f"--var {ascii(name)}: given twice"]
        out[name] = value
    return out


def _split_list(raw: str) -> list[str]:
    """A list variable typed as comma-separated values (empty items dropped)."""
    return [v.strip() for v in raw.split(",") if v.strip()]


def _shown(text: object) -> str:
    """Policy text for a prompt: escaped, without the quotes ascii() adds."""
    return ascii(str(text))[1:-1]


def _choose_templates(templates: dict[str, Any]) -> list[str]:
    ids = list(templates)
    if not ids:
        raise _NoAnswer("the policy has no templates; add one (see examples/policy.starter.json)")
    print("templates:")
    for i, tid in enumerate(ids, 1):
        desc = templates[tid].get("description") if isinstance(templates[tid], dict) else None
        print(f"  {i}. {_shown(tid)}" + (f" - {_shown(desc)}" if desc else ""))
    chosen: list[str] = []
    for part in _ask("Templates to use (numbers or ids, comma-separated): ").split(","):
        part = part.strip()
        if part.isdigit() and 1 <= int(part) <= len(ids):
            chosen.append(ids[int(part) - 1])
        elif part:
            chosen.append(part)  # an unknown id is reported by plan_server
    return chosen


def _cmd_add_server(args: argparse.Namespace) -> int:
    """Human-only: the TTY check and prompts keep an agent's shell (no TTY) from adding."""
    if not sys.stdin.isatty():
        _err("add-server needs an interactive terminal; run it yourself and confirm the prompt")
        return EXIT_DENIED
    try:
        resolved = config.policy_file(default_root())
    except config.PolicyPermissionError as e:
        _err(f"policy refused: {e}")
        return EXIT_DENIED
    old = resolved.read_bytes()
    try:
        policy_mod.parse_policy(old)
    except policy_mod.PolicyInvalidError as e:
        _err("the current policy is invalid; fix it first:")
        for line in e.errors:
            _err(f"  {line}")
        return EXIT_INVALID_POLICY
    doc = json.loads(old)
    pid = args.project_id
    if not policy_mod.ID_RE.fullmatch(pid):  # fullmatch: `$` would allow a final newline
        return _invalid([f"project id {ascii(pid)}: invalid identifier"])
    if pid in doc["projects"]:
        return _invalid([f"project {ascii(pid)}: already exists"])
    given = _parse_var_options(args.var)
    if isinstance(given, list):
        return _invalid(given)
    try:
        host_id = args.host
        if host_id is None:
            known = ", ".join(_shown(h) for h in doc["hosts"]) or "none"
            print(f"existing hosts: {known}")
            host_id = _ask("Host id (an existing one, or a new id): ")
        if not policy_mod.ID_RE.fullmatch(host_id):
            return _invalid([f"host id {ascii(host_id)}: invalid identifier"])
        new_host: dict[str, Any] | None = None
        if host_id in doc["hosts"]:
            if args.alias is not None or args.host_description is not None:
                return _invalid([f"host {ascii(host_id)} exists; --alias and "
                                 "--host-description are only for a new host"])  # fmt: skip
        else:
            alias = args.alias
            if alias is None:
                alias = _ask(f"SSH alias for new host {_shown(host_id)} (from your SSH config): ")
            hdesc = args.host_description
            if hdesc is None:
                hdesc = _ask("Host description (optional): ", required=False)
            new_host = {"ssh_alias": alias}
            if hdesc:
                new_host["description"] = hdesc
        if args.use is not None:
            use = [t.strip() for t in args.use.split(",") if t.strip()]
        else:
            use = _choose_templates(doc.get("templates") or {})
        try:
            plan = policy_mod.plan_server(
                old, host_id, use, given, new_host_vars={} if new_host is not None else None
            )
        except policy_mod.PolicyInvalidError as e:
            return _invalid(e.errors)
        for tid in plan.skipped:
            print(f"note: host {_shown(host_id)} already uses template {_shown(tid)}; skipped")
        values: dict[str, str | list[str]] = {}
        for name, raw in given.items():
            values[name] = _split_list(raw) if name in plan.list_vars else raw
        for name in plan.missing_vars:
            if name in plan.list_vars:
                values[name] = _split_list(_ask(f"Values for {name} (comma-separated): "))
            else:
                values[name] = _ask(f"Value for {name}: ")
        desc = args.description
        if desc is None:
            desc = _ask("Project description (optional): ", required=False)
    except _NoAnswer as e:
        _err(f"{e}; nothing written")
        return EXIT_OPERATIONAL
    project: dict[str, Any] = {"enabled": True, "host": host_id}
    if desc:
        project["description"] = desc
    if plan.use:
        project["use"] = list(plan.use)
    if values:
        project["vars"] = values
    try:
        new = policy_mod.add_server(old, pid, host_id=host_id, project=project, new_host=new_host)
    except policy_mod.PolicyInvalidError as e:
        return _invalid(e.errors)
    preview: dict[str, Any] = {"projects": {pid: project}}
    if new_host is not None:
        preview = {"hosts": {host_id: new_host}, **preview}
    print(f"add to {resolved} (typed text shown escaped):")
    print(json.dumps(preview, indent=2, ensure_ascii=True))
    print("the policy validates with this change.")
    if not _confirm("Add this server? [y/N] "):
        _err("not confirmed; nothing written")
        return EXIT_OPERATIONAL
    if resolved.read_bytes() != old:
        _err("policy changed while waiting for confirmation; nothing written, run again")
        return EXIT_OPERATIONAL
    backup = _write_policy(resolved, old, new)
    if backup is None:
        return EXIT_OPERATIONAL
    print(f"policy updated (previous version saved to {backup})")
    print("restart Claude Code (or reconnect the wayguard MCP server) to load the new policy")
    print(f"then check it with: wayguard-mcp actions list --server {pid}")
    return EXIT_OK


def _cmd_install_system() -> int:
    """Human-only: move the user policy to the root-owned system path (sudo)."""
    if not sys.stdin.isatty():
        _err("install-system needs an interactive terminal; run it yourself")
        return EXIT_DENIED
    root = default_root()
    target = config.SYSTEM_POLICY_PATH
    if os.path.lexists(target):
        _err(f"{target} already exists; change it with `proposals approve` or sudoedit")
        return EXIT_OPERATIONAL
    try:
        user = config.check_policy_file(config.policy_path(root), root)
        data = user.read_bytes()
    except config.PolicyPermissionError as e:
        _err(f"policy refused: {e}")
        return EXIT_DENIED
    try:
        policy_mod.parse_policy(data)
    except policy_mod.PolicyInvalidError as e:
        _err("policy invalid; nothing installed:")
        for line in e.errors:
            _err(f"  {line}")
        return EXIT_INVALID_POLICY
    print(f"install {user} as {target} (owner root, mode 0644).")
    print("Afterwards only sudo can change the policy, so no agent running as you can.")
    if not _confirm("Install the system policy? [y/N] "):
        _err("not confirmed; nothing installed")
        return EXIT_OPERATIONAL
    print("sudo may ask for your password")
    try:
        privileged.write_system_policy(data, create_dir=True)
    except privileged.PrivilegedError as e:
        _err(f"system policy not installed: {e}")
        return EXIT_OPERATIONAL
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
    moved = root / f"policy.json.moved-to-system-{stamp}"
    os.replace(config.policy_path(root), moved)
    print(f"installed {target}; your old policy is kept as {moved}")
    print("restart Claude Code (or reconnect the wayguard MCP server) to load it")
    return EXIT_OK


def _cmd_proposals(args: argparse.Namespace) -> int:
    root = default_root()
    cmd = args.proposals_command
    try:
        if cmd == "approve":
            return _cmd_approve(args)
        if cmd == "list":
            # fields are agent-written: ascii() escapes newlines, control and bidi chars
            for d in proposals.list_proposals(root, include_all=args.all):
                print(f"{ascii(d.get('id'))}  {ascii(d.get('status'))}  "
                      f"{ascii(d.get('created_at'))}  {ascii(d.get('server_id'))}  "
                      f"{ascii(str(d.get('goal'))[:60])}")  # fmt: skip
            return EXIT_OK
        if cmd == "show":
            d = proposals.get_proposal(root, args.id)
            print("# text written by the agent (untrusted, shown escaped)")
            for key, val in d.items():
                print(f"{ascii(key)[1:-1]}: {ascii(val)}")
            return EXIT_OK
        new = "dismissed" if cmd == "dismiss" else "done"
        proposals.set_status(root, args.id, new)
        print(f"{args.id}: {new}")
        return EXIT_OK
    except proposals.InvalidProposalIdError:
        _err("invalid proposal id")
        return EXIT_DENIED
    except proposals.ProposalNotFoundError:
        _err("proposal not found")
        return EXIT_DENIED
    except proposals.ProposalStateError:
        _err("proposal is already in a terminal state; status cannot change")
        return EXIT_OPERATIONAL


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "serve":
            from wayguard import mcp_server  # lazy: keep other commands import-light

            return mcp_server.serve(default_root())
        if args.command == "doctor":
            return doctor.run_doctor(default_root())
        if args.command == "hook":
            return claude_guard.run_hook(sys.stdin, sys.stdout, sys.stderr)
        if args.command == "init":
            return _cmd_init(args.force, not args.no_claude_guard)
        if args.command == "claude-guard":
            return _cmd_claude_guard(args.guard_command)
        if args.command == "policy":
            if args.policy_command == "install-system":
                return _cmd_install_system()
            return _cmd_validate()
        if args.command == "actions":
            return _cmd_actions_list(args.server)
        if args.command == "audit":
            return _cmd_audit(args)
        if args.command == "proposals":
            return _cmd_proposals(args)
        if args.command == "add-server":
            if args.describe:
                others = [
                    a
                    for a in (
                        "project_id",
                        "host",
                        "alias",
                        "host_description",
                        "description",
                        "use",
                    )
                    if getattr(args, a) is not None
                ]
                if others or args.var:
                    parser.error("add-server --describe takes no other arguments")
                return _cmd_describe()
            if args.project_id is None:
                parser.error("add-server: PROJECT_ID is required (or use --describe)")
            return _cmd_add_server(args)
        parser.print_help()
        return EXIT_OK
    except OSError:
        _err("operational error")
        return EXIT_OPERATIONAL
    except Exception:  # noqa: BLE001 - fail closed, never leak details (CON-006)
        _err("internal error")
        return EXIT_INTERNAL
