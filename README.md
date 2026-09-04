# scrub-agent-sessions

Scan and redact secrets from Claude Code, Codex, and Pi session logs using [gitleaks](https://github.com/gitleaks/gitleaks).

Agent sessions can contain API keys, tokens, passwords, and other secrets that appeared in conversations. This script detects and can redact them in place. It scans both supported agents by default, or one selected with `--agent`.

![Screenshot](screenshot.png)

## Scanned locations

Claude Code:

- `~/.claude/projects/` — session JSONL files
- `~/.claude/debug/` — debug logs
- `~/.claude/tasks/` — task JSON files
- `~/.claude/history.jsonl` — prompt history

Codex:

- `$CODEX_HOME/sessions/` — active session JSONL files
- `$CODEX_HOME/archived_sessions/` — archived session JSONL files, when present
- `$CODEX_HOME/history.jsonl` — prompt history
- `$CODEX_HOME/session_index.jsonl` — session metadata and titles

Pi:

- `$PI_CODING_AGENT_DIR/sessions/` — session JSONL files

`CODEX_HOME` defaults to `~/.codex`; `PI_CODING_AGENT_DIR` defaults to `~/.pi/agent`. Set `CLAUDE_ROOT`, `CODEX_HOME`, or `PI_CODING_AGENT_DIR` to override an agent data directory.

## Requirements

- [uv](https://docs.astral.sh/uv/) (Python dependencies are managed inline via PEP 723), or Python with `tqdm` installed (`pip install tqdm`)
- One of the following ways to run [gitleaks](https://github.com/gitleaks/gitleaks):
  - A local `gitleaks` binary, for example from `brew install gitleaks`
  - Docker with a running daemon that the current user can access

The local binary takes precedence. If it is unavailable but Docker is present, the script prints a warning, runs `docker pull zricethezav/gitleaks:latest` with visible download progress, and uses that image for the scan. The first run therefore requires network access, and subsequent runs still check whether the image is current.

## Usage

```bash
# Scan both agents (dry run)
./scrub-agent-sessions.py

# Scan only Codex, Claude Code, or Pi
./scrub-agent-sessions.py --agent codex
./scrub-agent-sessions.py --agent claude
./scrub-agent-sessions.py --agent pi

# Redact secrets in place
./scrub-agent-sessions.py --redact

# Delete session files older than 14 days
./scrub-agent-sessions.py --delete 14

# Save a JSON report
./scrub-agent-sessions.py --report /tmp/secrets.json

# Scan only specific targets
./scrub-agent-sessions.py --agent codex --type sessions
./scrub-agent-sessions.py --agent claude --type debug --type history

# Control redaction parallelism
./scrub-agent-sessions.py -j 8

# Delete old files, then redact those remaining
./scrub-agent-sessions.py --delete 30 --redact
```

Valid `--agent` values are `claude`, `codex`, `pi`, and `both`. The default is `both`.

Valid `--type` values are `projects`, `debug`, `tasks`, `sessions`, `archived-sessions`, `history`, and `session-index`. Multiple `--type` flags can be combined. Types that do not apply to the selected agent are ignored.

## How it works

The script runs gitleaks against each scan target and collects its findings into a merged report. In Docker mode, each host scan target is mounted at `/path`, while a separate bind mount carries the JSON report back to the host. Container paths in the report are translated back to host paths before reporting or redaction.

Detected secrets are replaced with `[REDACTED-<rule-id>]` markers, such as `[REDACTED-generic-api-key]`. JSON and JSONL records are parsed before replacement so redaction preserves their structure.

Gitleaks provides more than 100 detection rules covering AWS keys, GitHub and GitLab tokens, Slack tokens, JWTs, private keys, generic API keys, and credentials in URLs. See the [gitleaks default configuration](https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml) for the full list.

## Limitations

- Secrets using custom or proprietary formats may not be detected.
- Some false positives are possible, including high-entropy strings and UUIDs.
- Scan time depends on log volume. The `-j` option controls parallelism during redaction.

## License

Copyright (c) 2026 Werner Robitza.

This project is licensed under the MIT License. See the [LICENSE](LICENSE.md) file for details.
