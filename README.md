# agent-gate

A `PreToolUse` hook for Claude Code. It reads the tool call from stdin and
answers in one of three ways:

- **deny**: the call names a secret file (default: `.env`, `.env.*`, `*.pem`,
  `id_rsa*`, `credentials.json`, `auth.json`). Safe suffixes such as
  `.env.example` are exempt.
- **allow**: `Write`, `Edit`, `MultiEdit`, `NotebookEdit`, `Bash` or
  `PowerShell`, and every path found in the call resolves inside one of your
  configured `roots`.
- **no opinion**: prints nothing and exits 0. Claude Code then applies its own
  permission flow.

It never returns `ask`, so it never opens a prompt. `Read`, `Grep` and `Glob`
are never allowed by this hook; they are denied or ignored.

No runtime dependencies. Python 3.12 or newer.

## Install

With [uv](https://docs.astral.sh/uv/):

```
uv tool install git+https://github.com/lucasfvdev/agent-gate
```

From a clone, for development:

```
git clone https://github.com/lucasfvdev/agent-gate
cd agent-gate
uv sync
uv run pytest -q
```

## Configure

Copy `agent-gate.example.json` and edit it:

```json
{
  "roots": ["/work/my-project"],
  "deny_globs": [".env", ".env.*", "*.pem", "id_rsa*", "credentials.json", "auth.json"],
  "env_safe_suffixes": [".example", ".sample", ".template"]
}
```

| Key | Meaning |
|---|---|
| `roots` | Directories where `allow` is possible. Empty list: never allow, still deny. |
| `deny_globs` | File-name patterns, matched against every path segment, case-insensitive. |
| `env_safe_suffixes` | A segment ending in one of these is not denied. |

The config is read from `--config <file>`, else the `AGENT_GATE_CONFIG`
environment variable, else `./agent-gate.json`. If the file is missing or
invalid, the hook has no opinion.

## Register the hook in Claude Code

In `.claude/settings.json` (project) or `~/.claude/settings.json` (user):

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Write|Edit|MultiEdit|NotebookEdit|Read|Grep|Glob|Bash|PowerShell",
        "hooks": [
          {
            "type": "command",
            "command": "agent-gate --config /absolute/path/to/agent-gate.json"
          }
        ]
      }
    ]
  }
}
```

See the Claude Code hooks documentation for how a hook decision interacts with
your permission rules and permission mode. Test the hook with a synthetic call:

```
echo '{"tool_name":"Read","cwd":"/work/my-project","tool_input":{"file_path":"/work/my-project/.env"}}' \
  | agent-gate --config agent-gate.json
```

## Threat model

Goal: reduce the chance that an agent, by mistake or through injected
instructions, reads or writes a secret file, or writes outside the project,
without asking you each time.

How paths are handled: `~`, `..`, Git Bash drive paths (`/c/...`), Windows
separators and drive letters are normalised as text, case-insensitively.
Sibling directories that share a prefix (`/work/my-project-evil`) are outside.
Anything that cannot be resolved from the text (`$VAR`, `%VAR%`, command
substitution, UNC paths, 8.3 short names, unbalanced or escaped quotes) gives
no opinion, never `allow`. Deny checks still run on those commands.

## Limits

**It inspects the command text, not what a program does at runtime.**

- A script, interpreter or tool that builds a path while it runs is not seen.
  `python tool.py` is allowed when `tool.py` is inside a root, whatever it does.
- Network commands are not inspected. A command whose paths are all inside a
  root is allowed even if it uploads data.
- Paths are resolved as strings. Symlinks and junctions are not followed.
- `Grep` or `Glob` over a directory is not denied unless the call itself names
  a secret; the files inside are not listed.
- Matching is case-insensitive on every platform.
- It is not a sandbox. Use OS-level isolation for hard guarantees.

## Tests

```
uv run ruff format --check . && uv run ruff check .
uv run pytest -q
```

## License

MIT
