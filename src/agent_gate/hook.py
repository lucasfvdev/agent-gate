"""PreToolUse hook that never asks: it answers "allow", "deny", or stays silent.

- deny: a path or shell token matches a deny glob (secrets), safe suffixes excepted.
- allow: edit/shell tools only, when every detected path resolves inside a root.
- no opinion (prints nothing, exit 0): anything else, including unreadable input.
  Read/Grep/Glob are never allowed, only denied or ignored.

Limit: this inspects the command text, not what a program does at runtime.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import posixpath
import re
import sys
from pathlib import Path
from typing import Any

EDIT_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit"}
SEARCH_TOOLS = {"Read", "Grep", "Glob"}
SHELL_TOOLS = {"Bash", "PowerShell"}
SAFE_DEVICES = {"/dev/null", "/dev/stdin", "/dev/stdout", "/dev/stderr"}
DEFAULT_DENY = (".env", ".env.*", "*.pem", "id_rsa*", "credentials.json", "auth.json")
DEFAULT_SAFE = (".example", ".sample", ".template")
CONFIG_ENV = "AGENT_GATE_CONFIG"
CONFIG_DEFAULT = "agent-gate.json"
PATH_KEYS = {
    "Read": ("file_path", "path"),
    "Grep": ("path", "glob"),
    "Glob": ("path", "pattern"),
    "NotebookEdit": ("file_path", "notebook_path"),
}

_SPLIT = re.compile(r"""[\s"'|&;<>()=,`{}]+""")
_QUOTED = re.compile(r"\"([^\"]*)\"|'([^']*)'")
_PATH_START = re.compile(r"^(?:[A-Za-z]:[\\/]|[\\/]|~|\.{1,2}(?:[\\/]|$))")
_DRIVE_BASH = re.compile(r"^/([A-Za-z])(?:/(.*))?$")
_ABSOLUTE = re.compile(r"^(?:[A-Za-z]:)?/")
_DRIVE_RELATIVE = re.compile(r"^[A-Za-z]:(?![\\/])")
_SHORT_NAME = re.compile(r"~\d")
_WILDCARD = re.compile(r"[*?\[]")
_GENERIC = re.compile(r"^[*?]+(\.[*?]+)?$")
_ESCAPED_QUOTE = re.compile(r"\\['\"]")


class Rules:
    """Parsed configuration: resolved roots, deny globs and safe suffixes."""

    def __init__(self, config: dict[str, Any]) -> None:
        self.deny = [g.lower() for g in _str_list(config, "deny_globs", DEFAULT_DENY)]
        self.safe = tuple(s.lower() for s in _str_list(config, "env_safe_suffixes", DEFAULT_SAFE))
        roots = (resolve(r) for r in _str_list(config, "roots", ()))
        self.roots = [r for r in roots if r]
        self.samples = [s for g in self.deny for s in _samples(g)]

    def inside(self, path: str) -> bool:
        """True if `path` is a root or lies below one (sibling prefixes do not count)."""
        return any(path == r or path.startswith(r.rstrip("/") + "/") for r in self.roots)

    def denied(self, token: str) -> str | None:
        """Return a reason if any path segment of `token` is, or may expand to, a secret."""
        for seg in segments(token):
            if seg.endswith(self.safe):
                continue
            if any(fnmatch.fnmatchcase(seg, g) for g in self.deny):
                return f"matches a deny glob: {token}"
            if _may_expand_to_secret(seg, self.samples):
                return f"glob may expand to a secret: {token}"
        return None


def _str_list(config: dict[str, Any], key: str, default: tuple[str, ...]) -> list[str]:
    value = config.get(key, list(default))
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ValueError(f"config key {key!r} must be a list of strings")
    return value


def _samples(glob: str) -> list[str]:
    """Concrete names a deny glob stands for, used to test wildcard tokens like `.env*`."""
    bare = re.sub(r"\[[^\]]*\]", "x", glob)
    return [bare.replace("*", "x").replace("?", "x"), bare.replace("*", "").replace("?", "")]


def _may_expand_to_secret(seg: str, samples: list[str]) -> bool:
    """True if a wildcard segment could match a secret name; plain `*` or `*.*` do not count."""
    if not _WILDCARD.search(seg) or _GENERIC.match(seg):
        return False
    if not seg.startswith(".") and len(re.sub(r"[*?\[\]]", "", seg)) < 3:
        return False
    return any(fnmatch.fnmatchcase(s, seg) for s in samples)


def segments(token: str) -> list[str]:
    """Lowercase path segments without NTFS streams or trailing dots and spaces."""
    parts = (p.split(":", 1)[0].rstrip(" .").lower() for p in re.split(r"[\\/]", token))
    return [p for p in parts if p]


def resolve(value: str, cwd: str | None = None) -> str | None:
    """Normalise a path to lowercase `/` form without touching disk; None if unresolvable."""
    if not value or value[0] in "$%`" or value.startswith(("\\\\", "//")):
        return None
    if _DRIVE_RELATIVE.match(value):
        return None
    text = value.replace("\\", "/")
    drive = _DRIVE_BASH.match(text)
    if drive:
        text = f"{drive.group(1)}:/{drive.group(2) or ''}"
    elif text.startswith("~"):
        if text != "~" and not text.startswith("~/"):
            return None
        text = os.path.expanduser(text).replace("\\", "/")
    elif not _ABSOLUTE.match(text):
        base = resolve(cwd) if cwd else None
        if base is None:
            return None
        text = f"{base}/{text}"
    if _SHORT_NAME.search(text):
        return None
    text = re.sub(r"/+", "/", text)
    parts = [p if p in (".", "..") else p.rstrip(" .") for p in text.split("/")]
    return posixpath.normpath("/".join(parts)).lower()


def tokens(command: str) -> list[str]:
    """Split a command; a quoted path (spaces allowed) stays one token."""
    whole: list[str] = []

    def grab(match: re.Match[str]) -> str:
        text = match.group(1) if match.group(1) is not None else match.group(2)
        if _PATH_START.match(text) and not re.search(r"[\"'`$]", text):
            whole.append(text)
            return " "
        return match.group(0)

    rest = _QUOTED.sub(grab, command)
    return whole + [t for t in _SPLIT.split(rest) if t]


def _is_path_like(token: str) -> bool:
    return bool(_PATH_START.match(token)) or "/" in token or "\\" in token


def _quotes_unclear(command: str) -> bool:
    """True for escaped or unbalanced quotes: the shell may read them differently."""
    odd = command.count("'") % 2 == 1 or command.count('"') % 2 == 1
    return bool(_ESCAPED_QUOTE.search(command)) or odd


def _paths_inside(items: list[str], rules: Rules, cwd: str | None) -> bool:
    for item in items:
        if item in SAFE_DEVICES:
            continue
        path = resolve(item, cwd)
        if path is None or not rules.inside(path):
            return False
    return True


def _shell_allowed(command: str, toks: list[str], rules: Rules, cwd: str | None) -> bool:
    base = resolve(cwd) if cwd else None
    if base is None or not rules.inside(base) or _quotes_unclear(command):
        return False
    if any(t[0] in "$%`" for t in toks):
        return False
    return _paths_inside([t for t in toks if _is_path_like(t)], rules, cwd)


def _candidates(tool: str, tool_input: dict[str, Any]) -> list[str]:
    """Strings of the tool input that name paths or globs."""
    keys = PATH_KEYS.get(tool, ("file_path",))
    return [v for k in keys if isinstance(v := tool_input.get(k), str) and v]


def decide(payload: dict[str, Any], config: dict[str, Any]) -> dict[str, str] | None:
    """Return {'decision': 'allow'|'deny', 'reason': ...} or None for no opinion."""
    tool, tool_input = payload.get("tool_name"), payload.get("tool_input")
    if tool not in EDIT_TOOLS | SEARCH_TOOLS | SHELL_TOOLS or not isinstance(tool_input, dict):
        return None
    rules = Rules(config)
    cwd = payload["cwd"] if isinstance(payload.get("cwd"), str) else None
    command = tool_input.get("command")
    if tool in SHELL_TOOLS:
        if not isinstance(command, str):
            return None
        toks = tokens(command)
        naive = [t for t in _SPLIT.split(command) if t] if _quotes_unclear(command) else []
        scan = toks + naive
    else:
        toks = scan = _candidates(tool, tool_input)
    for item in scan:
        reason = rules.denied(item)
        if reason:
            return {"decision": "deny", "reason": reason}
    if tool in SEARCH_TOOLS:
        return None
    if tool in SHELL_TOOLS:
        ok = _shell_allowed(command or "", toks, rules, cwd)
    else:
        ok = bool(toks) and _paths_inside(toks, rules, cwd)
    return {"decision": "allow", "reason": "all paths inside the configured roots"} if ok else None


def main(argv: list[str] | None = None) -> int:
    """Read a PreToolUse payload from stdin and print the decision, if any. Always exit 0."""
    parser = argparse.ArgumentParser(description="PreToolUse guard for AI coding agents.")
    parser.add_argument(
        "--config", help=f"config file (default: ${CONFIG_ENV}, then ./agent-gate.json)"
    )
    args, _ = parser.parse_known_args(argv)
    try:
        payload = json.loads(sys.stdin.read())
        path = Path(args.config or os.environ.get(CONFIG_ENV) or CONFIG_DEFAULT)
        result = decide(payload, json.loads(path.read_text(encoding="utf-8")))
    except Exception:  # noqa: BLE001 - any failure means no opinion, never a prompt
        result = None
    if result:
        output = {
            "hookEventName": "PreToolUse",
            "permissionDecision": result["decision"],
            "permissionDecisionReason": f"agent-gate: {result['reason']}",
        }
        sys.stdout.write(json.dumps({"hookSpecificOutput": output}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
