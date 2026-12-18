"""Build one immutable, commit-addressed Obveri website artifact."""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import stat
import subprocess
from pathlib import Path

ROOT = Path(__file__).absolute().parents[1]
MARKER_SCHEMA = "obveri-static-site-v2"
REPARSE_POINT_ATTRIBUTE = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 1024)
COMMIT_PATTERN = re.compile(r"[0-9a-f]{40,64}")

# Git paths are the immutable inputs. Artifact paths are the only files exposed
# to Cloudflare Pages.
FILES = {
    "index.html": Path("index.html"),
    "website/th/index.html": Path("th/index.html"),
    "website/404.html": Path("404.html"),
    "website/_headers": Path("_headers"),
    "website/_redirects": Path("_redirects"),
    "website/robots.txt": Path("robots.txt"),
    "website/sitemap.xml": Path("sitemap.xml"),
    "website/assets/site.css": Path("assets/site.css"),
    "website/assets/site.js": Path("assets/site.js"),
    "assets/brand/obveri-mark.svg": Path("assets/obveri-mark.svg"),
    "assets/brand/obveri-cover.jpg": Path("assets/obveri-cover.jpg"),
}


def _is_reparse_stat(result: os.stat_result) -> bool:
    attributes = getattr(result, "st_file_attributes", 0)
    return stat.S_ISLNK(result.st_mode) or bool(attributes & REPARSE_POINT_ATTRIBUTE)


def _is_reparse_point(path: Path) -> bool:
    try:
        return _is_reparse_stat(path.lstat())
    except FileNotFoundError:
        return False


def _assert_no_reparse_components(path: Path) -> None:
    absolute = path.absolute()
    parts = absolute.parts
    current = Path(parts[0])
    candidates = [current]
    for part in parts[1:]:
        current /= part
        candidates.append(current)
    for candidate in candidates:
        try:
            result = candidate.lstat()
        except FileNotFoundError:
            continue
        if _is_reparse_stat(result):
            raise ValueError(f"refusing reparse-point path component: {candidate}")


def _git(repository: Path, *arguments: str, text: bool = False) -> bytes | str:
    environment = os.environ.copy()
    environment["GIT_NO_REPLACE_OBJECTS"] = "1"
    result = subprocess.run(
        ["git", "-C", str(repository), *arguments],
        check=True,
        capture_output=True,
        text=text,
        env=environment,
    )
    return result.stdout.strip() if text else result.stdout


def _same_path(first: Path, second: Path) -> bool:
    return os.path.normcase(os.path.abspath(first)) == os.path.normcase(os.path.abspath(second))


def _repository_root(requested: Path) -> Path:
    repository = requested.absolute()
    _assert_no_reparse_components(repository)
    discovered = Path(str(_git(repository, "rev-parse", "--show-toplevel", text=True))).absolute()
    if not _same_path(repository, discovered):
        raise ValueError(f"repository must be its Git top level: {repository}")
    return repository


def _resolve_commit(repository: Path, reference: str) -> str:
    commit = str(_git(repository, "rev-parse", "--verify", f"{reference}^{{commit}}", text=True))
    if not COMMIT_PATTERN.fullmatch(commit):
        raise ValueError(f"Git returned an invalid commit object name: {commit!r}")
    return commit


def _verify_builder(repository: Path, commit: str) -> None:
    relative = "scripts/build_website.py"
    expected_path = repository / relative
    running_path = Path(__file__).absolute()
    if not _same_path(running_path, expected_path):
        raise ValueError(f"release builder must execute from the selected repository: {expected_path}")
    try:
        committed_builder = _git(repository, "cat-file", "blob", f"{commit}:{relative}")
    except subprocess.CalledProcessError as error:
        raise ValueError(f"commit {commit} lacks its release builder: {relative}") from error
    assert isinstance(committed_builder, bytes)
    if running_path.read_bytes() != committed_builder:
        raise ValueError("release builder differs from the pinned Git commit")


def _read_commit_sources(repository: Path, commit: str) -> dict[Path, bytes]:
    sources: dict[Path, bytes] = {}
    for git_path, artifact_path in FILES.items():
        try:
            content = _git(repository, "cat-file", "blob", f"{commit}:{git_path}")
        except subprocess.CalledProcessError as error:
            raise ValueError(f"commit {commit} lacks required website blob: {git_path}") from error
        assert isinstance(content, bytes)
        sources[artifact_path] = content
    return sources


def _manifest_digest(expected: dict[Path, bytes]) -> str:
    digest = hashlib.sha256()
    for relative, content in sorted(expected.items(), key=lambda item: item[0].as_posix()):
        digest.update(relative.as_posix().encode("utf-8"))
        digest.update(b"\0")
        digest.update(str(len(content)).encode("ascii"))
        digest.update(b"\0")
        digest.update(content)
    return digest.hexdigest()


def _marker_path(build_root: Path, commit: str) -> Path:
    return build_root / f".site-{commit}.complete"


def _marker_content(commit: str, manifest: str) -> bytes:
    return f"{MARKER_SCHEMA}\ncommit={commit}\nmanifest-sha256={manifest}\n".encode("ascii")


def _ensure_build_root(repository: Path) -> Path:
    build_root = repository / "dist"
    _assert_no_reparse_components(build_root)
    try:
        build_root.mkdir()
    except FileExistsError:
        pass
    if not build_root.is_dir() or _is_reparse_point(build_root):
        raise ValueError(f"refusing invalid website build root: {build_root}")
    _assert_no_reparse_components(build_root)
    return build_root


def _read_regular_file(path: Path) -> bytes:
    if _is_reparse_point(path):
        raise ValueError(f"refusing reparse-point artifact file: {path}")
    with path.open("rb") as handle:
        opened = os.fstat(handle.fileno())
        named = path.stat(follow_symlinks=False)
        if not stat.S_ISREG(opened.st_mode) or _is_reparse_stat(named):
            raise ValueError(f"refusing non-regular artifact file: {path}")
        if (opened.st_dev, opened.st_ino) != (named.st_dev, named.st_ino):
            raise ValueError(f"artifact file changed identity while opening: {path}")
        content = handle.read()
        after = os.fstat(handle.fileno())
        named_after = path.stat(follow_symlinks=False)
        if (opened.st_size, opened.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
            raise ValueError(f"artifact file changed while reading: {path}")
        if _is_reparse_stat(named_after) or (opened.st_dev, opened.st_ino) != (
            named_after.st_dev,
            named_after.st_ino,
        ):
            raise ValueError(f"artifact file changed identity while reading: {path}")
        return content


def _walk_artifact(root: Path) -> tuple[set[Path], set[Path]]:
    if _is_reparse_point(root) or not root.is_dir():
        raise ValueError(f"refusing invalid artifact root: {root}")
    files: set[Path] = set()
    directories: set[Path] = set()
    pending = [root]
    while pending:
        directory = pending.pop()
        if _is_reparse_point(directory):
            raise ValueError(f"refusing reparse-point artifact directory: {directory}")
        with os.scandir(directory) as entries:
            for entry in entries:
                path = Path(entry.path)
                relative = path.relative_to(root)
                result = path.lstat()
                if _is_reparse_stat(result):
                    raise ValueError(f"refusing reparse-point artifact entry: {path}")
                if stat.S_ISDIR(result.st_mode):
                    directories.add(relative)
                    pending.append(path)
                elif stat.S_ISREG(result.st_mode):
                    files.add(relative)
                else:
                    raise ValueError(f"refusing non-regular artifact entry: {path}")
    return files, directories


def _validate_artifact(root: Path, expected: dict[Path, bytes]) -> None:
    expected_files = set(expected)
    expected_directories = {parent for path in expected_files for parent in path.parents if parent != Path(".")}
    files, directories = _walk_artifact(root)
    if files != expected_files or directories != expected_directories:
        raise ValueError(f"artifact allowlist mismatch at {root}")
    for relative, content in expected.items():
        if _read_regular_file(root / relative) != content:
            raise ValueError(f"artifact file differs from pinned Git commit: {relative}")


def _validate_marker(marker: Path, expected: bytes) -> None:
    try:
        actual = _read_regular_file(marker)
    except FileNotFoundError as error:
        raise ValueError(f"artifact is incomplete; completion marker is missing: {marker}") from error
    if actual != expected:
        raise ValueError(f"refusing invalid artifact completion marker: {marker}")


def _write_artifact(destination: Path, expected: dict[Path, bytes]) -> None:
    for relative, content in expected.items():
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        _assert_no_reparse_components(target.parent)
        with target.open("xb") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())


def build(repository_path: Path, reference: str) -> tuple[Path, str]:
    repository = _repository_root(repository_path)
    commit = _resolve_commit(repository, reference)
    _verify_builder(repository, commit)
    expected = _read_commit_sources(repository, commit)
    manifest = _manifest_digest(expected)
    build_root = _ensure_build_root(repository)
    destination = build_root / f"site-{commit}"
    marker = _marker_path(build_root, commit)
    expected_marker = _marker_content(commit, manifest)

    _assert_no_reparse_components(destination)
    if destination.exists():
        raise ValueError(f"refusing existing commit-addressed output: {destination}")
    if marker.exists() or _is_reparse_point(marker):
        raise ValueError(f"refusing stale or unsafe completion marker: {marker}")

    destination.mkdir()
    _assert_no_reparse_components(destination)
    _write_artifact(destination, expected)
    _validate_artifact(destination, expected)
    with marker.open("xb") as handle:
        handle.write(expected_marker)
        handle.flush()
        os.fsync(handle.fileno())
    _validate_marker(marker, expected_marker)
    _validate_artifact(destination, expected)
    return destination, commit


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--repository",
        type=Path,
        default=ROOT,
        help="Git repository top level (default: repository containing this script)",
    )
    parser.add_argument(
        "--commit",
        default="HEAD",
        help="commit reference to resolve once and pin (default: HEAD)",
    )
    args = parser.parse_args()
    destination, commit = build(args.repository, args.commit)
    print(f"website commit: {commit}")
    print(f"website artifact: {destination}")


if __name__ == "__main__":
    main()
