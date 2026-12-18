"""Stable Git worktree candidate hashing used by ``obveri run``."""

from __future__ import annotations

import hashlib
import os
import stat
import subprocess
from pathlib import Path

REPARSE_POINT_ATTRIBUTE = 0x400


class CandidateChangedError(RuntimeError):
    """The candidate could not be read as one stable, direct-file snapshot."""


def git_worktree_root(invocation: str | Path) -> Path:
    """Return the canonical Git worktree containing *invocation*."""
    cwd = Path(invocation).expanduser().resolve(strict=True)
    if not cwd.is_dir():
        raise CandidateChangedError("invocation directory is not a directory")
    try:
        completed = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            cwd=cwd,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=15,
        )
        text = completed.stdout.decode("utf-8", errors="strict").strip()
        root = Path(text).resolve(strict=True)
    except (OSError, subprocess.SubprocessError, UnicodeError) as exc:
        raise CandidateChangedError("invocation directory is not in a Git worktree") from exc
    if not root.is_dir() or not cwd.is_relative_to(root):
        raise CandidateChangedError("Git returned an invalid worktree root")
    return root


def _git_paths(root: Path) -> list[bytes]:
    try:
        completed = subprocess.run(
            ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
            cwd=root,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise CandidateChangedError("Git candidate inventory is unavailable") from exc
    return sorted(path for path in completed.stdout.split(b"\0") if path)


def _fingerprint(value: os.stat_result) -> tuple[int, int, int, int, int]:
    return (value.st_mode, value.st_size, value.st_mtime_ns, getattr(value, "st_dev", 0), getattr(value, "st_ino", 0))


def _direct_regular(value: os.stat_result) -> bool:
    return stat.S_ISREG(value.st_mode) and not bool(getattr(value, "st_file_attributes", 0) & REPARSE_POINT_ATTRIBUTE)


def candidate_digest(invocation: str | Path) -> str:
    """Hash tracked (including deleted) and non-ignored untracked files.

    Git commands are always rooted at the canonical worktree, so nested invocation
    directories produce the same identity. The framing is intentionally versioned
    by its exact length/kind/content sequence and is compatible with the original
    ``scripts/hash_candidate.py`` recipe.
    """
    root = git_worktree_root(invocation)
    raw_paths = _git_paths(root)
    seen: list[tuple[bytes, bytes, bytes, Path, tuple[int, int, int, int, int] | None]] = []
    for raw_path in raw_paths:
        try:
            relative = os.fsdecode(raw_path)
        except UnicodeError as exc:
            raise CandidateChangedError("candidate path cannot be decoded") from exc
        path = root / relative
        try:
            before = path.lstat()
        except FileNotFoundError:
            seen.append((raw_path, b"M", b"", path, None))
            continue
        if not _direct_regular(before):
            raise CandidateChangedError("candidate contains a non-direct regular file")
        try:
            content = path.read_bytes()
            after = path.lstat()
        except OSError as exc:
            raise CandidateChangedError("candidate file became unavailable") from exc
        fingerprint = _fingerprint(after)
        if _fingerprint(before) != fingerprint or len(content) != after.st_size:
            raise CandidateChangedError("candidate file changed while being read")
        seen.append((raw_path, b"F", content, path, fingerprint))
    if _git_paths(root) != raw_paths:
        raise CandidateChangedError("candidate path set changed while being read")
    for _, kind, _, path, fingerprint in seen:
        try:
            current = path.lstat()
        except FileNotFoundError:
            if kind != b"M":
                raise CandidateChangedError("candidate file disappeared while being read")
        else:
            if kind == b"M" or not _direct_regular(current) or _fingerprint(current) != fingerprint:
                raise CandidateChangedError("candidate file changed while being read")
    digest = hashlib.sha256()
    for raw_path, kind, content, _, _ in seen:
        digest.update(len(raw_path).to_bytes(8, "big"))
        digest.update(raw_path)
        digest.update(kind)
        digest.update(len(content).to_bytes(8, "big"))
        digest.update(content)
    return digest.hexdigest()


def repository_id(root: str | Path) -> str:
    canonical = str(git_worktree_root(root)).replace("\\", "/").casefold().encode("utf-8")
    framed = b"obveri:repository-id:v1\0" + len(canonical).to_bytes(8, "big") + canonical
    return "sha256:" + hashlib.sha256(framed).hexdigest()
