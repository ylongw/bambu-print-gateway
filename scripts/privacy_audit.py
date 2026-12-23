#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Check the workspace and Git history without printing matched secrets."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
LOCAL_CONFIGS = (
    ".privacy-audit.local.yaml",
    ".privacy-audit.local.yml",
    ".privacy-audit.local.json",
)
Patterns = list[tuple[str, re.Pattern[str]]]

_ACCESS_CODE = re.compile(
    r"""(?:^|[{,])\s*["']?access_code["']?\s*:\s*["']?"""
    r"""(?!(?:0{8}|x{8}|changeme|replace[_-].*|your[_-].*|example|placeholder)\b)"""
    r"""[a-z0-9_-]{8,}(?=["'\s,}]|$)""",
    re.I | re.M,
)
DEFAULT_FORBIDDEN_PATTERNS: Patterns = [
    ("private_key_block", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("personal_mac_home", re.compile(r"/Users/(?!example|user|alice|bob)[a-zA-Z0-9._-]+/")),
    (
        "personal_linux_home",
        re.compile(r"/home/(?!example|user|alice|bob|gateway)[a-zA-Z0-9._-]+/"),
    ),
    ("cf_service_secret_literal", re.compile(r"CF-Access-Client-Secret:\s*[a-f0-9]{32,}", re.I)),
    ("bearer_secret_literal", re.compile(r"Authorization:\s*Bearer\s+[A-Za-z0-9_-]{24,}")),
    ("bambu_access_code_yaml", _ACCESS_CODE),
]

IGNORED_DIRS = {
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    "dist",
    "build",
}


def config_path(explicit: Path | None) -> Path | None:
    path = explicit or os.environ.get("PRIVACY_AUDIT_CONFIG")
    if path:
        return Path(path).expanduser().resolve()
    return next((ROOT / name for name in LOCAL_CONFIGS if (ROOT / name).is_file()), None)


def load_patterns(path: Path | None = None) -> Patterns:
    patterns = DEFAULT_FORBIDDEN_PATTERNS.copy()
    path = config_path(path)
    if path is None:
        return patterns
    try:
        text = path.read_text(encoding="utf-8")
        raw = json.loads(text) if path.suffix == ".json" else yaml.safe_load(text)
    except (OSError, ValueError, yaml.YAMLError, RecursionError) as exc:
        raise ValueError("Cannot read or parse the privacy audit configuration") from exc

    entries = raw.get("patterns") if isinstance(raw, dict) else raw  # Legacy JSON list
    if not isinstance(entries, list):
        raise ValueError("Expected a patterns list")
    names = {name for name, _ in patterns}
    for index, entry in enumerate(entries, 1):
        if not isinstance(entry, dict) or entry.keys() - {"name", "regex", "ignore_case"}:
            raise ValueError(f"Invalid fields in rule {index}")
        name, regex = entry.get("name"), entry.get("regex")
        ignore_case = entry.get("ignore_case", False)
        if not isinstance(name, str) or not name.strip() or name in names:
            raise ValueError(f"Missing or duplicate name in rule {index}")
        if not isinstance(regex, str) or not regex or not isinstance(ignore_case, bool):
            raise ValueError(f"Invalid regex or ignore_case in rule {index}")
        try:
            pattern = re.compile(regex, re.I if ignore_case else 0)
        except (re.error, OverflowError, RecursionError) as exc:
            raise ValueError(f"Invalid regex in rule {index}") from exc
        names.add(name)
        patterns.append((name, pattern))
    return patterns


def iter_workspace_files(config: Path | None = None) -> list[Path]:
    excluded = {ROOT / name for name in LOCAL_CONFIGS}
    if config:
        excluded.add(config.resolve())
    files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames if d not in IGNORED_DIRS and not d.endswith(".egg-info")]
        for fname in filenames:
            path = Path(dirpath) / fname
            if path in excluded or fname == ".coverage" or ".sqlite3" in fname:
                continue
            if path.suffix in {".pyc", ".png", ".jpg", ".jpeg", ".zip", ".whl"}:
                continue
            files.append(path)
    return sorted(files)


def is_private_yaml(path: Path) -> bool:
    return path.suffix.lower() in {".yaml", ".yml"} and not path.stem.endswith(".example")


def scan_workspace(patterns: Patterns, config: Path | None = None) -> tuple[list[str], int]:
    hits: list[str] = []
    files = iter_workspace_files(config)
    for path in files:
        rel = path.relative_to(ROOT)
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            hits.append(f"{rel}: unreadable")
            continue
        for name, pattern in patterns:
            if pattern is _ACCESS_CODE and not is_private_yaml(path):
                continue
            count = sum(1 for _ in pattern.finditer(text))
            if count:
                hits.append(f"{rel}: pattern={name} count={count}")
    return hits, len(files)


def scan_git_history(patterns: Patterns) -> list[str]:
    if not (ROOT / ".git").exists():
        return []
    log = subprocess.run(
        ["git", "-C", str(ROOT), "log", "--all", "--no-color", "-p", "--", "."],
        capture_output=True,
        text=True,
        errors="replace",
        check=False,
    )
    if log.returncode != 0:
        return [f"git-history: git log failed (rc={log.returncode})"]

    # Only the access-code rule is file-type dependent. Include both sides of renames.
    yaml_lines = []
    in_yaml = False
    for line in log.stdout.splitlines():
        if line.startswith("diff --git "):
            in_yaml = False
        elif line.startswith(("--- a/", "+++ b/")):
            in_yaml |= is_private_yaml(Path(line[6:].rstrip()))
        elif in_yaml and line.startswith(("+", "-")):
            yaml_lines.append(line[1:])
    yaml_changes = "\n".join(yaml_lines)
    hits = []
    for name, pattern in patterns:
        text = yaml_changes if pattern is _ACCESS_CODE else log.stdout
        count = sum(1 for _ in pattern.finditer(text))
        if count:
            hits.append(f"git-history: pattern={name} count={count}")
    return hits


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, help="Private YAML or legacy JSON rule file")
    args = parser.parse_args()
    path = config_path(args.config)
    try:
        patterns = load_patterns(path)
    except ValueError as exc:
        parser.error(str(exc))
    findings, file_count = scan_workspace(patterns, path)
    findings.extend(scan_git_history(patterns))
    if findings:
        print("PRIVACY AUDIT FAILED:")
        for item in findings:
            print(f"  - {item}")
        return 1
    print(f"PRIVACY AUDIT PASS ({file_count} files checked, 0 leaks)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
