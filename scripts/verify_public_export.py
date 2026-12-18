#!/usr/bin/env python3
"""Fail-closed checks for a clean Obveri public-source export.

This is a narrow pre-publication guard, not a replacement for a dedicated history
and secret scanner. Findings identify only the relative file, rule and line; the
matched value is deliberately never printed.
"""

from __future__ import annotations

import argparse
import json
import os
import re
from pathlib import Path
from typing import Any


MAX_TEXT_BYTES = 10 * 1024 * 1024
REQUIRED_CONTRACTS = (
    "CODE_OF_CONDUCT.md",
    "CONTRIBUTING.md",
    "GOVERNANCE.md",
    "LICENSE",
    "README.md",
    "SECURITY.md",
    "SUPPORT.md",
    "docs/PRIVACY_AND_DATA_HANDLING.md",
    "docs/PUBLIC_RELEASE_PROCESS.md",
)
SENSITIVE_NAMES = {
    ".env",
    ".env.local",
    ".env.production",
    "credentials.json",
    "service-account.json",
}
SENSITIVE_SUFFIXES = {".key", ".p12", ".pfx", ".pem"}
CONTENT_RULES = (
    (
        "private-local-path",
        re.compile(
            r"(?i)(?:[a-z]:[/\\]Users[/\\]admin(?:[/\\]|\b)|"
            r"[efgh]:[/\\](?:AgentWorkspace|F-rescue|Projects)(?:[/\\]|\b)|"
            "/" + r"Users/(?!me(?:/|\b)|<user>(?:/|\b))[^/\s]+/)"
        ),
    ),
    (
        "credential-pattern",
        re.compile(
            r"(?:AKIA[0-9A-Z]{16}|"
            r"gh[pousr]_[A-Za-z0-9_]{30,}|"
            r"github_pat_[A-Za-z0-9_]{40,}|"
            r"xox[baprs]-[A-Za-z0-9-]{20,})"
        ),
    ),
    ("private-key-material", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
)


def _finding(path: str, rule: str, line: int | None = None) -> dict[str, Any]:
    finding: dict[str, Any] = {"path": path, "rule": rule}
    if line is not None:
        finding["line"] = line
    return finding


def scan_tree(root: Path) -> list[dict[str, Any]]:
    root = root.resolve()
    findings: list[dict[str, Any]] = []
    if not root.is_dir():
        return [_finding(".", "missing-export-root")]
    if (root / ".git").exists():
        findings.append(_finding(".git", "git-metadata"))

    for path in sorted(root.rglob("*"), key=lambda item: item.as_posix().lower()):
        relative = path.relative_to(root).as_posix()
        if path.is_symlink():
            findings.append(_finding(relative, "symlink"))
            continue
        if not path.is_file():
            continue
        lowered_name = path.name.lower()
        if lowered_name in SENSITIVE_NAMES or path.suffix.lower() in SENSITIVE_SUFFIXES:
            findings.append(_finding(relative, "sensitive-filename"))
        try:
            size = path.stat().st_size
            if size > MAX_TEXT_BYTES:
                continue
            raw = path.read_bytes()
        except OSError:
            findings.append(_finding(relative, "unreadable-file"))
            continue
        if b"\x00" in raw:
            continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        for rule, pattern in CONTENT_RULES:
            for match in pattern.finditer(text):
                line = text.count("\n", 0, match.start()) + 1
                findings.append(_finding(relative, rule, line))

    return sorted(findings, key=lambda item: (item["path"], item["rule"], item.get("line", 0)))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True, help="extracted git archive to inspect")
    parser.add_argument(
        "--require-contracts",
        action="store_true",
        help="require the public governance and data-handling files",
    )
    args = parser.parse_args()

    findings = scan_tree(args.root)
    if args.require_contracts:
        for relative in REQUIRED_CONTRACTS:
            if not (args.root / relative).is_file():
                findings.append(_finding(relative, "missing-public-contract"))
    findings.sort(key=lambda item: (item["path"], item["rule"], item.get("line", 0)))
    result = {
        "schema": "obveri-public-export-check-v1",
        "status": "BLOCK" if findings else "PASS",
        "root": "<export-root>",
        "finding_count": len(findings),
        "findings": findings,
    }
    print(json.dumps(result, indent=2, sort_keys=True))
    return 2 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
