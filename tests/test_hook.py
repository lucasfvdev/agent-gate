"""Tests for agent_gate.hook. All paths are synthetic."""

from __future__ import annotations

import io
import json
from pathlib import Path
from typing import Any

import pytest

from agent_gate import hook
from agent_gate.hook import decide, main

ROOT = "/work/my-project"
WROOT = "C:/work/my-project"
CONFIG: dict[str, Any] = {
    "roots": [ROOT, WROOT],
    "deny_globs": [".env", ".env.*", "*.pem", "id_rsa*", "credentials.json", "auth.json"],
    "env_safe_suffixes": [".example", ".sample", ".template"],
}


def call(tool: str, cwd: str = ROOT, config: dict[str, Any] | None = None, **tool_input: Any):
    """Run decide() on a synthetic PreToolUse payload."""
    payload = {"tool_name": tool, "cwd": cwd, "tool_input": tool_input}
    return decide(payload, CONFIG if config is None else config)


def verdict(result: dict[str, str] | None) -> str | None:
    return result["decision"] if result else None


# --- edit tools: allow inside roots -------------------------------------------------


@pytest.mark.parametrize(
    ("tool", "cwd", "key", "path"),
    [
        ("Write", ROOT, "file_path", "/work/my-project/src/a.py"),
        ("Edit", ROOT, "file_path", "/work/my-project/README.md"),
        ("MultiEdit", ROOT, "file_path", "/work/my-project/src/b.py"),
        ("NotebookEdit", ROOT, "notebook_path", "/work/my-project/nb.ipynb"),
        ("Write", WROOT, "file_path", "C:/work/my-project/src/a.py"),
        ("Write", WROOT, "file_path", "C:\\work\\my-project\\src\\a.py"),
        ("Write", WROOT, "file_path", "c:\\WORK\\My-Project\\src\\a.py"),
        ("Write", ROOT, "file_path", "src/a.py"),
        ("Write", ROOT, "file_path", "/work/my-project/src/../a.py"),
        ("Write", ROOT, "file_path", "/work/my-project/.env.example"),
        ("Write", ROOT, "file_path", "/work/my-project/.env.sample"),
    ],
)
def test_edit_inside_roots_is_allowed(tool: str, cwd: str, key: str, path: str) -> None:
    assert verdict(call(tool, cwd, **{key: path})) == "allow"


@pytest.mark.parametrize(
    "path",
    [
        "/work/other/a.py",
        "/work/my-project-evil/a.py",
        "/work/my-project/../other/a.py",
        "../x.py",
        "/etc/hosts",
        "C:/other/a.py",
        "\\\\server\\share\\a.py",
        "$HOME/a.py",
        "/work/my-proje~1/a.py",
    ],
)
def test_edit_outside_roots_has_no_opinion(path: str) -> None:
    assert call("Write", file_path=path) is None


def test_edit_with_home_prefix_has_no_opinion(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOME", "/home/someone")
    monkeypatch.setenv("USERPROFILE", "/home/someone")
    assert call("Write", file_path="~/notes.txt") is None


def test_edit_without_path_has_no_opinion() -> None:
    assert call("Write") is None
    assert call("Write", file_path="") is None


# --- deny: secrets ------------------------------------------------------------------


@pytest.mark.parametrize(
    "path",
    [
        "/work/my-project/.env",
        "/work/my-project/.env.local",
        "/work/my-project/.env.production",
        "/work/my-project/certs/server.pem",
        "/work/my-project/id_rsa",
        "/work/my-project/id_rsa.pub",
        "/work/my-project/credentials.json",
        "/work/my-project/sub/auth.json",
        "/work/my-project/.ENV",
        "/work/my-project/.env::$DATA",
        "/work/my-project/.env.",
        "C:\\work\\my-project\\.env",
        "/elsewhere/.env",
        ".env",
    ],
)
def test_secret_paths_are_denied_for_write(path: str) -> None:
    result = call("Write", file_path=path)
    assert verdict(result) == "deny"


def test_deny_reason_names_the_offender() -> None:
    result = call("Write", file_path="/work/my-project/.env")
    assert result is not None
    assert ".env" in result["reason"]


def test_safe_suffix_outside_roots_has_no_opinion() -> None:
    assert call("Write", file_path="/work/other/.env.example") is None


def test_custom_deny_glob_is_honoured() -> None:
    config = {**CONFIG, "deny_globs": ["*.secret"]}
    assert verdict(call("Write", config=config, file_path="/work/my-project/a.secret")) == "deny"
    assert verdict(call("Write", config=config, file_path="/work/my-project/.env")) == "allow"


def test_default_deny_globs_apply_when_key_missing() -> None:
    config = {"roots": [ROOT]}
    assert verdict(call("Write", config=config, file_path="/work/my-project/.env")) == "deny"


# --- search tools: deny or no opinion, never allow -----------------------------------


def test_read_inside_roots_is_never_allowed() -> None:
    assert call("Read", file_path="/work/my-project/src/a.py") is None


def test_read_secret_is_denied() -> None:
    assert verdict(call("Read", file_path="/work/my-project/.env")) == "deny"


def test_read_outside_roots_has_no_opinion() -> None:
    assert call("Read", file_path="/etc/hosts") is None


def test_grep_secret_path_is_denied() -> None:
    assert verdict(call("Grep", pattern="TOKEN", path="/work/my-project/.env.local")) == "deny"


def test_grep_secret_glob_is_denied() -> None:
    assert verdict(call("Grep", pattern="BEGIN", glob="*.pem")) == "deny"


def test_grep_regex_pattern_is_not_treated_as_a_path() -> None:
    assert call("Grep", pattern=r"\.env", path="/work/my-project/src") is None


@pytest.mark.parametrize("pattern", ["**/.env*", "**/.env.local", "**/*.pem", "secrets/id_rsa*"])
def test_glob_that_reaches_secrets_is_denied(pattern: str) -> None:
    assert verdict(call("Glob", pattern=pattern)) == "deny"


@pytest.mark.parametrize("pattern", ["**/*.py", "*", "src/**/*.md"])
def test_harmless_glob_has_no_opinion(pattern: str) -> None:
    assert call("Glob", pattern=pattern) is None


# --- shell tools --------------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "ls",
        "git status",
        "cat src/a.py",
        "cat ./src/a.py",
        "cat /work/my-project/src/a.py",
        "echo hi > /work/my-project/out.txt",
        "cat src/a.py > /dev/null",
        'cat "/work/my-project/my dir/a.txt"',
        "cat .env.example",
        "ls *.py",
        "ls src/../tests",
        "cat a.txt && cat b.txt | wc -l",
    ],
)
def test_shell_inside_roots_is_allowed(command: str) -> None:
    assert verdict(call("Bash", command=command)) == "allow"


@pytest.mark.parametrize(
    "command",
    [
        "cat /etc/passwd",
        "cp src/a.py /tmp/a.py",
        "echo hi > /work/other/x",
        "cd .. && cat x",
        "cat ../x",
        "cat $HOME/x",
        "cat ~/x",
        "cat $(echo /etc/passwd)",
        "cat `echo /etc/passwd`",
        'echo "unbalanced',
        "cat /work/my-proje~1/a",
        "type \\\\server\\share\\a",
    ],
)
def test_shell_outside_roots_has_no_opinion(command: str) -> None:
    assert call("Bash", command=command) is None


@pytest.mark.parametrize(
    "command",
    [
        "cat .env",
        "cat ./.env",
        'cat "/work/my-project/.env"',
        'cat "$PWD/.env"',
        "cat .env.production",
        "cat src/../.env",
        "ls .env*",
        "cat .e?v",
        "cat .e[n]v",
        "cat {.env,x}",
        "cat server.pem",
        "ls *.pe*",
        'bash -c "cat .env"',
        "cat /elsewhere/.env",
        "echo x > .env",
        "cat id_rsa",
    ],
)
def test_shell_secrets_are_denied(command: str) -> None:
    assert verdict(call("Bash", command=command)) == "deny"


def test_shell_git_bash_drive_paths() -> None:
    assert verdict(call("Bash", WROOT, command="cat /c/work/my-project/a.py")) == "allow"
    assert call("Bash", WROOT, command="cat /c/work/other/a.py") is None
    assert verdict(call("Bash", WROOT, command="cat /c/work/my-project/.env")) == "deny"


def test_powershell_windows_paths() -> None:
    allowed = call("PowerShell", WROOT, command="Get-Content C:\\work\\my-project\\a.txt")
    assert verdict(allowed) == "allow"
    denied = call("PowerShell", WROOT, command="Get-Content C:\\work\\my-project\\.env")
    assert verdict(denied) == "deny"
    assert call("PowerShell", WROOT, command="Get-Content C:\\work\\other\\a.txt") is None


def test_shell_with_cwd_outside_roots_has_no_opinion() -> None:
    assert call("Bash", "/somewhere/else", command="ls") is None


def test_shell_secret_is_denied_even_with_cwd_outside_roots() -> None:
    assert verdict(call("Bash", "/somewhere/else", command="cat .env")) == "deny"


def test_shell_without_cwd_has_no_opinion() -> None:
    payload = {"tool_name": "Bash", "tool_input": {"command": "ls"}}
    assert decide(payload, CONFIG) is None


# --- degenerate input ---------------------------------------------------------------


def test_unknown_tool_has_no_opinion() -> None:
    assert call("WebFetch", url="https://example.com/.env") is None


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"tool_name": "Bash"},
        {"tool_name": "Bash", "tool_input": "ls", "cwd": ROOT},
        {"tool_name": "Bash", "tool_input": {"command": 5}, "cwd": ROOT},
        {"tool_name": "Write", "tool_input": {"file_path": ["a"]}, "cwd": ROOT},
    ],
)
def test_malformed_payload_has_no_opinion(payload: dict[str, Any]) -> None:
    assert decide(payload, CONFIG) is None


def test_empty_roots_never_allow_but_still_deny() -> None:
    config = {**CONFIG, "roots": []}
    assert call("Write", config=config, file_path="/work/my-project/a.py") is None
    assert verdict(call("Write", config=config, file_path="/work/my-project/.env")) == "deny"


def test_decide_never_returns_ask() -> None:
    inputs = [
        ("Write", {"file_path": "/work/my-project/a"}),
        ("Write", {"file_path": "/etc/x"}),
        ("Bash", {"command": "cat .env"}),
        ("Bash", {"command": "rm -rf /"}),
        ("Read", {"file_path": "/work/my-project/a"}),
    ]
    for tool, tool_input in inputs:
        assert verdict(call(tool, **tool_input)) in {"allow", "deny", None}


# --- entry point --------------------------------------------------------------------


def run_main(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    stdin: str,
    argv: list[str] | None = None,
) -> tuple[int, str]:
    monkeypatch.setattr("sys.stdin", io.StringIO(stdin))
    code = main(argv)
    return code, capsys.readouterr().out


def write_config(tmp_path: Path, config: Any = CONFIG) -> Path:
    path = tmp_path / "cfg.json"
    path.write_text(json.dumps(config), encoding="utf-8")
    return path


def payload_json(tool: str, **tool_input: Any) -> str:
    return json.dumps({"tool_name": tool, "cwd": ROOT, "tool_input": tool_input})


def test_main_prints_deny_in_claude_code_format(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = write_config(tmp_path)
    code, out = run_main(
        monkeypatch, capsys, payload_json("Read", file_path="/x/.env"), ["--config", str(cfg)]
    )
    parsed = json.loads(out)["hookSpecificOutput"]
    assert code == 0
    assert parsed["hookEventName"] == "PreToolUse"
    assert parsed["permissionDecision"] == "deny"
    assert parsed["permissionDecisionReason"]


def test_main_prints_allow(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = write_config(tmp_path)
    stdin = payload_json("Write", file_path="/work/my-project/a.py")
    code, out = run_main(monkeypatch, capsys, stdin, ["--config", str(cfg)])
    assert code == 0
    assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "allow"


def test_main_prints_nothing_without_opinion(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = write_config(tmp_path)
    stdin = payload_json("Write", file_path="/etc/hosts")
    assert run_main(monkeypatch, capsys, stdin, ["--config", str(cfg)]) == (0, "")


@pytest.mark.parametrize("stdin", ["", "not json", "[1, 2]", "null"])
def test_main_survives_unreadable_stdin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], stdin: str
) -> None:
    cfg = write_config(tmp_path)
    assert run_main(monkeypatch, capsys, stdin, ["--config", str(cfg)]) == (0, "")


def test_main_survives_missing_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    stdin = payload_json("Read", file_path="/x/.env")
    argv = ["--config", str(tmp_path / "missing.json")]
    assert run_main(monkeypatch, capsys, stdin, argv) == (0, "")


@pytest.mark.parametrize("content", ["{broken", '{"roots": "/work"}', '{"deny_globs": [1]}', "[]"])
def test_main_survives_unreadable_config(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    content: str,
) -> None:
    cfg = tmp_path / "cfg.json"
    cfg.write_text(content, encoding="utf-8")
    stdin = payload_json("Read", file_path="/x/.env")
    assert run_main(monkeypatch, capsys, stdin, ["--config", str(cfg)]) == (0, "")


def test_main_reads_config_from_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("AGENT_GATE_CONFIG", str(write_config(tmp_path)))
    _, out = run_main(monkeypatch, capsys, payload_json("Read", file_path="/x/.env"))
    assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_main_reads_default_config_from_working_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("AGENT_GATE_CONFIG", raising=False)
    (tmp_path / "agent-gate.json").write_text(json.dumps(CONFIG), encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    _, out = run_main(monkeypatch, capsys, payload_json("Read", file_path="/x/.env"))
    assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_main_flag_wins_over_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("AGENT_GATE_CONFIG", str(tmp_path / "missing.json"))
    cfg = write_config(tmp_path)
    stdin = payload_json("Read", file_path="/x/.env")
    _, out = run_main(monkeypatch, capsys, stdin, ["--config", str(cfg)])
    assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_main_internal_error_means_no_opinion(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def boom(*_: Any) -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr(hook, "decide", boom)
    cfg = write_config(tmp_path)
    stdin = payload_json("Read", file_path="/x/.env")
    assert run_main(monkeypatch, capsys, stdin, ["--config", str(cfg)]) == (0, "")


def test_example_config_is_valid_and_loads() -> None:
    example = Path(__file__).resolve().parent.parent / "agent-gate.example.json"
    config = json.loads(example.read_text(encoding="utf-8"))
    assert verdict(call("Write", config=config, file_path="/work/my-project/a.py")) == "allow"
    assert verdict(call("Write", config=config, file_path="/work/my-project/.env")) == "deny"
