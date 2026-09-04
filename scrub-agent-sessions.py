#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = [
#   "tqdm",
# ]
# ///
"""
Scan and redact secrets from Claude Code, Codex, and Pi session logs using gitleaks.

Claude Code: ~/.claude/projects/, debug/, tasks/, and history.jsonl
Codex:       ~/.codex/sessions/, archived_sessions/, history.jsonl, and
             session_index.jsonl
Pi:          ~/.pi/agent/sessions/
"""

import argparse
import itertools
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from dataclasses import dataclass
from multiprocessing import Pool
from pathlib import Path

from tqdm import tqdm

HOME = Path.home()
CLAUDE_ROOT = Path(os.environ.get("CLAUDE_ROOT", HOME / ".claude"))
CODEX_ROOT = Path(os.environ.get("CODEX_HOME", HOME / ".codex"))
PI_AGENT_ROOT = Path(os.environ.get("PI_CODING_AGENT_DIR", HOME / ".pi" / "agent"))
GITLEAKS_IMAGE = "zricethezav/gitleaks:latest"

# ======================================================================================================================
# STYLING

IS_TTY = sys.stdout.isatty()


def style(code: str) -> str:
    return f"\033[{code}m" if IS_TTY else ""


BOLD = style("1")
DIM = style("2")
RED = style("0;31")
GREEN = style("0;32")
YELLOW = style("0;33")
CYAN = style("0;36")
RESET = style("0")


def mask_secret(secret: str) -> str:
    if len(secret) > 12:
        return secret[:4] + "\u00b7" * min(len(secret) - 8, 20) + secret[-4:]
    if len(secret) > 4:
        return secret[:2] + "\u00b7" * (len(secret) - 3) + secret[-1:]
    return "\u00b7\u00b7\u00b7\u00b7"


def short_path(p: str) -> str:
    return p.replace(str(HOME), "~")


def short_path_truncated(p: str, max_len: int = 70) -> str:
    rel = short_path(p)
    if len(rel) > max_len:
        parts = rel.split("/")
        rel = "~/" + "\u2026/" + "/".join(parts[-2:])
    return rel


def human_size(path: Path) -> str:
    try:
        result = subprocess.run(
            ["du", "-sh", str(path)], capture_output=True, text=True
        )
        return result.stdout.split()[0]
    except Exception:
        return "?"


class Spinner:
    """Indeterminate progress spinner for work whose duration we can't predict.

    gitleaks scans a whole directory tree in one call and parallelizes across
    files internally, so there's no meaningful per-step count to show. A spinner
    with an elapsed-time readout is the honest alternative to a fake bar.
    """

    FRAMES = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"

    def __init__(self, label: str) -> None:
        self.label = label
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._start = 0.0

    def __enter__(self) -> "Spinner":
        self._start = time.monotonic()
        if IS_TTY:
            self._thread = threading.Thread(target=self._spin, daemon=True)
            self._thread.start()
        else:
            print(f"  {CYAN}▸{RESET} {self.label}...", flush=True)
        return self

    def _spin(self) -> None:
        for frame in itertools.cycle(self.FRAMES):
            if self._stop.is_set():
                break
            sys.stdout.write(
                f"\r  {CYAN}{frame}{RESET} {self.label} "
                f"{DIM}({self.elapsed():.0f}s){RESET}"
            )
            sys.stdout.flush()
            time.sleep(0.1)

    def elapsed(self) -> float:
        return time.monotonic() - self._start

    def __exit__(self, *exc: object) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join()
        if IS_TTY:
            sys.stdout.write("\r\033[K")
            sys.stdout.flush()


# ======================================================================================================================
# SCAN


@dataclass
class ScanTarget:
    path: Path
    label: str
    agent: str
    target_type: str


AGENTS = ("claude", "codex", "pi")
ALL_TARGET_TYPES = (
    "projects",
    "debug",
    "tasks",
    "sessions",
    "archived-sessions",
    "history",
    "session-index",
)


def get_scan_targets(
    agents: list[str], types: list[str] | None = None
) -> list[ScanTarget]:
    enabled = set(types) if types else set(ALL_TARGET_TYPES)
    targets: list[ScanTarget] = []

    candidates: dict[str, tuple[tuple[str, Path, str, bool], ...]] = {
        "claude": (
            ("projects", CLAUDE_ROOT / "projects", "projects (session logs)", True),
            ("debug", CLAUDE_ROOT / "debug", "debug logs", True),
            ("tasks", CLAUDE_ROOT / "tasks", "task files", True),
            ("history", CLAUDE_ROOT / "history.jsonl", "prompt history", False),
        ),
        "codex": (
            ("sessions", CODEX_ROOT / "sessions", "sessions", True),
            (
                "archived-sessions",
                CODEX_ROOT / "archived_sessions",
                "archived sessions",
                True,
            ),
            ("history", CODEX_ROOT / "history.jsonl", "prompt history", False),
            (
                "session-index",
                CODEX_ROOT / "session_index.jsonl",
                "session index",
                False,
            ),
        ),
        "pi": (
            ("sessions", PI_AGENT_ROOT / "sessions", "sessions", True),
        ),
    }

    for agent in agents:
        for target_type, path, label, is_directory in candidates[agent]:
            path_exists = path.is_dir() if is_directory else path.is_file()
            if target_type in enabled and path_exists:
                targets.append(ScanTarget(path, label, agent, target_type))
    return targets


# ======================================================================================================================
# GITLEAKS


@dataclass(frozen=True)
class GitleaksRunner:
    use_docker: bool = False

    def command(self, *args: str) -> list[str]:
        if self.use_docker:
            return ["docker", "run", "--rm", GITLEAKS_IMAGE, *args]
        return ["gitleaks", *args]

    def scan_command(self, target_path: str, report_path: str) -> list[str]:
        args = [
            "dir",
            "--no-banner",
            "--no-color",
            "-r",
            report_path,
            "-f",
            "json",
            target_path,
        ]
        if not self.use_docker:
            return self.command(*args)

        host_target = str(Path(target_path).resolve())
        host_report = str(Path(report_path).resolve())
        args[4] = "/report.json"
        args[-1] = "/path"
        return [
            "docker",
            "run",
            "--rm",
            "-v",
            f"{host_target}:/path",
            "-v",
            f"{host_report}:/report.json",
            GITLEAKS_IMAGE,
            *args,
        ]

    def host_path(self, reported_path: str, target_path: str) -> str:
        if not self.use_docker:
            return reported_path
        try:
            relative_path = Path(reported_path).relative_to("/path")
        except ValueError:
            return reported_path
        return str(Path(target_path).resolve() / relative_path)


def get_gitleaks_runner() -> GitleaksRunner | None:
    if shutil.which("gitleaks"):
        return GitleaksRunner()
    if not shutil.which("docker"):
        return None

    print(
        f"  {YELLOW}!{RESET} gitleaks not found; using the Docker image "
        f"{BOLD}{GITLEAKS_IMAGE}{RESET}",
        flush=True,
    )
    print(f"  {CYAN}\u25b8{RESET} Pulling image (download progress follows)...", flush=True)
    pull = subprocess.run(["docker", "pull", GITLEAKS_IMAGE])
    if pull.returncode != 0:
        print(f"  {RED}\u2717{RESET} Failed to pull {GITLEAKS_IMAGE}")
        return None
    print()
    return GitleaksRunner(use_docker=True)


def scan_target(target_path: str, runner: GitleaksRunner) -> list[dict]:
    """Run gitleaks on a single target."""
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
        report_path = f.name

    try:
        subprocess.run(
            runner.scan_command(target_path, report_path),
            capture_output=True,
            text=True,
        )
        if os.path.getsize(report_path) > 0:
            with open(report_path) as f:
                data = json.load(f)
            if not isinstance(data, list):
                return []
            for finding in data:
                if isinstance(finding, dict) and isinstance(finding.get("File"), str):
                    finding["File"] = runner.host_path(finding["File"], target_path)
            return data
        return []
    except Exception:
        return []
    finally:
        os.unlink(report_path)


def _replace_in_json(obj, secret: str, replacement: str) -> tuple[object, int]:
    """Replace `secret` with `replacement` in every string inside a JSON tree."""
    if isinstance(obj, dict):
        count = 0
        new: dict = {}
        for k, v in obj.items():
            nv, c = _replace_in_json(v, secret, replacement)
            new[k] = nv
            count += c
        return new, count
    if isinstance(obj, list):
        count = 0
        new_list: list = []
        for v in obj:
            nv, c = _replace_in_json(v, secret, replacement)
            new_list.append(nv)
            count += c
        return new_list, count
    if isinstance(obj, str) and secret in obj:
        return obj.replace(secret, replacement), obj.count(secret)
    return obj, 0


def _secret_candidates(secret: str):
    """Yield decoded-string variants of a raw-bytes secret.

    Gitleaks reports matches from the raw file bytes; when a secret sits inside
    a JSON-escaped string, its regex can bleed into adjacent escape sequences
    and punctuation (e.g. a JWT followed by `\\n-` gets reported as
    `<jwt>\\n-`). Those characters are JSON or Markdown syntax, not part of
    the decoded value, so also try the prefix before each JSON escape.
    """
    seen: set[str] = set()
    for s in (secret, secret.rstrip("\\"), secret.lstrip("\\"), secret.strip("\\")):
        if s and s not in seen:
            seen.add(s)
            yield s
    for match in re.finditer(r'\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4})', secret):
        candidate = secret[: match.start()]
        if candidate and candidate not in seen:
            seen.add(candidate)
            yield candidate


def _redact_line(line: str, findings: list[dict]) -> tuple[str, int]:
    """Redact findings in a single line, preserving JSON structure when parseable."""
    nl = ""
    body = line
    while body and body[-1] in "\r\n":
        nl = body[-1] + nl
        body = body[:-1]
    if not body.strip():
        return line, 0

    try:
        obj = json.loads(body)
    except json.JSONDecodeError:
        obj = None

    total = 0
    if obj is not None:
        for finding in findings:
            secret = finding.get("Secret", "")
            if not secret or len(secret) < 4:
                continue
            replacement = f"[REDACTED-{finding.get('RuleID', 'unknown')}]"
            for cand in _secret_candidates(secret):
                obj, count = _replace_in_json(obj, cand, replacement)
                if count > 0:
                    total += count
                    break
        if total > 0:
            return json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + nl, total
        return line, 0

    out = body
    for finding in findings:
        secret = finding.get("Secret", "")
        if not secret or len(secret) < 4:
            continue
        replacement = f"[REDACTED-{finding.get('RuleID', 'unknown')}]"
        if secret in out:
            out = out.replace(secret, replacement)
            total += 1
    if total > 0:
        return out + nl, total
    return line, 0


def redact_file(args: tuple[str, list[dict]]) -> tuple[int, bool]:
    """Redact secrets in a single file. Called in worker processes.

    For JSON/JSONL content we parse each line, replace inside string values, and
    reserialize — a naive byte-level replace can eat adjacent escape characters
    and corrupt the JSON (see _secret_candidates).
    """
    fpath, file_findings = args
    try:
        with open(fpath, "r", errors="replace") as fh:
            content = fh.read()
    except OSError:
        return 0, False

    is_jsonish = fpath.endswith((".json", ".jsonl"))
    total = 0

    if is_jsonish:
        lines = content.splitlines(keepends=True)
        new_lines = []
        for line in lines:
            new_line, count = _redact_line(line, file_findings)
            new_lines.append(new_line)
            total += count
        new_content = "".join(new_lines)
    else:
        new_content = content
        for finding in file_findings:
            secret = finding.get("Secret", "")
            if not secret or len(secret) < 4:
                continue
            replacement = f"[REDACTED-{finding.get('RuleID', 'unknown')}]"
            if secret in new_content:
                new_content = new_content.replace(secret, replacement)
                total += 1

    if total > 0:
        try:
            with open(fpath, "w") as fh:
                fh.write(new_content)
            return total, True
        except OSError:
            return 0, False
    return 0, False


# ======================================================================================================================
# DELETE


def delete_old_files(targets: list[ScanTarget], days: int) -> tuple[int, int]:
    cutoff = time.time() - days * 86400
    count = 0
    freed = 0
    for target in targets:
        if not target.path.is_dir():
            continue
        for f in target.path.rglob("*"):
            if not f.is_file():
                continue
            if f.suffix not in (".jsonl", ".json", ".txt"):
                continue
            try:
                if f.stat().st_mtime < cutoff:
                    freed += f.stat().st_size
                    f.unlink()
                    count += 1
            except OSError:
                pass
    return count, freed


# ======================================================================================================================
# REPORT


def print_report(findings: list[dict]) -> None:
    by_rule = Counter(f["RuleID"] for f in findings)
    by_file = Counter(f["File"] for f in findings)

    print(f"\n  {RED}{BOLD}{len(findings)}{RESET} potential secret(s) found\n")

    print(f"  {BOLD}By type:{RESET}")
    for rule, count in by_rule.most_common():
        bar = "\u2588" * min(count // 2 + 1, 30)
        print(f"    {rule:35s} {count:4d}  {DIM}{bar}{RESET}")

    print(f"\n  {BOLD}Affected files:{RESET} {len(by_file)}")
    print(f"\n  {BOLD}Top files:{RESET}")
    for fpath, count in by_file.most_common(10):
        rel = short_path_truncated(fpath)
        print(f"    {count:4d}  {DIM}{rel}{RESET}")

    print(f"\n  {BOLD}Sample findings:{RESET}")
    seen_rules: set[str] = set()
    for f in findings:
        if f["RuleID"] in seen_rules:
            continue
        seen_rules.add(f["RuleID"])
        masked = mask_secret(f.get("Secret", ""))
        rel = short_path_truncated(f["File"])
        line = f.get("StartLine", "?")
        print(
            f"    {YELLOW}\u25b8{RESET} [{f['RuleID']}] L{line}: {DIM}{masked}{RESET}"
        )
        print(f"      {DIM}{rel}{RESET}")
        if len(seen_rules) >= 5:
            break


# ======================================================================================================================
# MAIN


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--agent",
        choices=(*AGENTS, "both"),
        default="both",
        help="Agent whose sessions to scan (default: both)",
    )
    parser.add_argument(
        "--redact", action="store_true", help="Replace secrets in-place"
    )
    parser.add_argument(
        "--delete", type=int, metavar="DAYS", help="Delete files older than N days"
    )
    parser.add_argument(
        "--report",
        type=str,
        metavar="PATH",
        help="Save JSON report to PATH",
    )
    parser.add_argument(
        "--type",
        "-t",
        action="append",
        metavar="TYPE",
        choices=ALL_TARGET_TYPES,
        help=f"Scan only specific targets (choices: {', '.join(ALL_TARGET_TYPES)}). "
        "Can be repeated. Defaults to all.",
    )
    parser.add_argument(
        "--workers",
        "-j",
        type=int,
        default=4,
        help="Number of parallel workers (default: 4)",
    )
    args = parser.parse_args()

    runner = get_gitleaks_runner()
    if runner is None:
        print(
            f"  {RED}\u2717{RESET} gitleaks is unavailable. Install gitleaks or "
            "start Docker and try again."
        )
        sys.exit(1)

    agents = list(AGENTS) if args.agent == "both" else [args.agent]
    roots = {"claude": CLAUDE_ROOT, "codex": CODEX_ROOT, "pi": PI_AGENT_ROOT}
    missing_agents = [agent for agent in agents if not roots[agent].is_dir()]
    available_agents = [agent for agent in agents if agent not in missing_agents]

    if not available_agents:
        missing = ", ".join(short_path(str(roots[agent])) for agent in missing_agents)
        print(f"  {RED}\u2717{RESET} Agent data directory does not exist: {missing}")
        sys.exit(1)

    for agent in missing_agents:
        print(
            f"  {YELLOW}!{RESET} Skipping {agent}: "
            f"{short_path(str(roots[agent]))} does not exist"
        )

    targets = get_scan_targets(available_agents, args.type)
    if not targets:
        locations = ", ".join(
            short_path(str(roots[agent])) for agent in available_agents
        )
        print(f"  {YELLOW}!{RESET} No matching scannable files found in {locations}")
        sys.exit(0)

    # Header
    try:
        version = subprocess.run(
            runner.command("version"), capture_output=True, text=True
        ).stdout.strip()
    except Exception:
        version = ""
    print()
    print(f"  {BOLD}Agent Session Log Scrubber{RESET}")
    print(f"  {DIM}powered by gitleaks {version}{RESET}")
    print()

    for t in targets:
        size = human_size(t.path)
        print(
            f"  {CYAN}\u25b8{RESET} {t.agent.capitalize()} {t.label}: "
            f"{BOLD}{size}{RESET}"
        )
    print()

    # Delete old files
    if args.delete is not None:
        print(
            f"  {YELLOW}!{RESET} Deleting files older than {BOLD}{args.delete}{RESET} days..."
        )
        count, freed = delete_old_files(targets, args.delete)
        mb = freed / 1048576
        print(
            f"  {GREEN}\u2713{RESET} Deleted {BOLD}{count}{RESET} files, freed {BOLD}{mb:.1f} MB{RESET}\n"
        )

    # Scan. gitleaks already parallelizes across files within a single call, so
    # one process per target saturates the machine; we just show a spinner.
    print(f"  {BOLD}Scanning for secrets...{RESET}\n")

    findings: list[dict] = []
    for t in targets:
        target_label = f"{t.agent.capitalize()} {t.label}"
        with Spinner(f"Scanning {target_label}") as spinner:
            result = scan_target(str(t.path), runner)
            elapsed = spinner.elapsed()
        findings.extend(result)
        print(
            f"  {GREEN}✓{RESET} {target_label}: {BOLD}{len(result)}{RESET} "
            f"finding(s) {DIM}({elapsed:.0f}s){RESET}"
        )
    print()

    if not findings:
        print(f"\n  {GREEN}\u2713 No secrets found.{RESET}\n")
        sys.exit(0)

    print_report(findings)
    print()

    # Save report
    if args.report is not None:
        dest = Path(args.report)
        with open(dest, "w") as report_file:
            json.dump(findings, report_file, indent=2)
        print(f"  {CYAN}\u25b8{RESET} Report saved to: {BOLD}{dest}{RESET}")
        print(f"    {DIM}(contains secret values \u2014 handle with care!){RESET}\n")

    # Redact
    if not args.redact:
        print(f"  {DIM}Dry run complete. To redact secrets in-place, run:{RESET}")
        command = [sys.argv[0], "--redact"]
        if args.agent != "both":
            command.extend(("--agent", args.agent))
        for target_type in args.type or []:
            command.extend(("--type", target_type))
        print(f"  {BOLD}{' '.join(command)}{RESET}\n")
        sys.exit(0)

    print(f"  {BOLD}Redacting secrets...{RESET}\n")

    by_file: dict[str, list[dict]] = {}
    for finding in findings:
        by_file.setdefault(finding["File"], []).append(finding)

    work_items = list(by_file.items())

    with Pool(min(args.workers, len(work_items))) as pool:
        results = list(
            tqdm(
                pool.imap(redact_file, work_items),
                total=len(work_items),
                desc="  Redacting",
                bar_format="  {l_bar}{bar:40}{r_bar}",
                colour="green",
            )
        )

    total_redacted = sum(r[0] for r in results)
    files_modified = sum(1 for r in results if r[1])

    print(
        f"\n  {GREEN}\u2713{RESET} Redacted {BOLD}{total_redacted}{RESET} secret(s) across {BOLD}{files_modified}{RESET} file(s)"
    )
    print(f"\n  {DIM}Re-run without --redact to verify no secrets remain.{RESET}\n")


if __name__ == "__main__":
    main()
