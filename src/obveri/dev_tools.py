"""Safe, shell-free resolution of allowlisted developer tool commands for `obveri run`.

Developer workflows commonly invoke `npm`, `npx`, `pnpm`, `uv`, `node`, `python`,
or `pytest`. On Windows, `npm`/`npx`/`pnpm` are normally `.cmd`/`.ps1` shims,
which Obveri refuses to execute through a shell. This module resolves ONLY bare
allowlisted tool names directly to canonical native executables (for example,
`node.exe` + `npm-cli.js`) without ever invoking `cmd.exe`, PowerShell, or `/bin/sh`.

Arbitrary `.cmd`, `.bat`, `.ps1`, `.sh`, or relative/absolute script paths are
NOT rewritten and continue to fail closed under the strict executable gate.
"""

from __future__ import annotations

import os
import shutil
import stat
import sys
from pathlib import Path

ALLOWLISTED_DEV_TOOLS = frozenset(
    {"npm", "npx", "pnpm", "uv", "node", "python", "python3", "pytest"}
)

_REPARSE_ATTR = 0x400


class DevToolResolutionError(ValueError):
    """Raised when an allowlisted dev tool cannot be safely resolved without a shell."""


def _is_bare_allowlisted_tool(token: str) -> str | None:
    if not token or "\x00" in token:
        return None
    if "/" in token or "\\" in token or ":" in token:
        return None
    lowered = token.casefold()
    return lowered if lowered in ALLOWLISTED_DEV_TOOLS else None


def _verify_regular_file(path: Path, *, platform_name: str) -> Path:
    try:
        lstat_val = path.lstat()
        canonical = path.resolve(strict=True)
    except OSError as exc:
        raise DevToolResolutionError(f"resolved target is unavailable: {path}") from exc
    if platform_name == "win32":
        if not stat.S_ISREG(lstat_val.st_mode) or bool(
            getattr(lstat_val, "st_file_attributes", 0) & _REPARSE_ATTR
        ):
            raise DevToolResolutionError(
                f"resolved Windows target must be a non-reparse regular file: {path}"
            )
    else:
        try:
            st = canonical.stat()
        except OSError as exc:
            raise DevToolResolutionError(f"resolved target cannot be stat'd: {path}") from exc
        if not stat.S_ISREG(st.st_mode):
            raise DevToolResolutionError(f"resolved target is not a regular file: {path}")
    return canonical


def _find_node_exe(which=shutil.which) -> Path:
    located = which("node.exe") or which("node")
    if not located:
        raise DevToolResolutionError("node.exe was not found on PATH for JS tool resolution")
    node_path = Path(located)
    if node_path.suffix.casefold() != ".exe":
        raise DevToolResolutionError("resolved node target is not a direct .exe binary")
    return _verify_regular_file(node_path, platform_name="win32")


def _find_js_cli(
    tool: str,
    *,
    node_exe: Path,
    relative_candidates: tuple[tuple[str, ...], ...],
    which=shutil.which,
) -> Path:
    search_roots: list[Path] = [node_exe.parent]
    shim = which(f"{tool}.cmd") or which(tool)
    if shim:
        shim_dir = Path(shim).parent
        if shim_dir not in search_roots:
            search_roots.append(shim_dir)
    for root in search_roots:
        for parts in relative_candidates:
            candidate = root.joinpath(*parts)
            if candidate.exists():
                return _verify_regular_file(candidate, platform_name="win32")
    raise DevToolResolutionError(
        f"unable to locate direct JS entrypoint for '{tool}' without invoking a shell"
    )


def resolve_dev_command(
    raw_argv: list[str],
    *,
    platform_name: str | None = None,
    which=shutil.which,
) -> list[str]:
    """Rewrite a bare allowlisted dev tool name to direct shell-free argv.

    Non-allowlisted commands and explicit paths are returned unchanged.
    """
    if not raw_argv:
        return raw_argv
    tool = _is_bare_allowlisted_tool(raw_argv[0])
    if tool is None:
        return list(raw_argv)

    plat = platform_name or sys.platform
    rest = list(raw_argv[1:])

    if plat == "win32":
        if tool in ("npm", "npx"):
            node_exe = _find_node_exe(which=which)
            cli_js = _find_js_cli(
                tool,
                node_exe=node_exe,
                relative_candidates=(
                    ("node_modules", "npm", "bin", f"{tool}-cli.js"),
                ),
                which=which,
            )
            return [str(node_exe), str(cli_js), *rest]

        if tool == "pnpm":
            direct_pnpm = which("pnpm.exe")
            if direct_pnpm and Path(direct_pnpm).suffix.casefold() == ".exe":
                exe = _verify_regular_file(Path(direct_pnpm), platform_name="win32")
                return [str(exe), *rest]
            node_exe = _find_node_exe(which=which)
            pnpm_cjs = _find_js_cli(
                "pnpm",
                node_exe=node_exe,
                relative_candidates=(
                    ("node_modules", "pnpm", "bin", "pnpm.cjs"),
                    ("node_modules", "pnpm", "dist", "pnpm.cjs"),
                    ("pnpm.cjs",),
                ),
                which=which,
            )
            return [str(node_exe), str(pnpm_cjs), *rest]

        # Direct native .exe tools: uv, node, python, python3, pytest
        lookup_names = (f"{tool}.exe", "python.exe") if tool == "python3" else (f"{tool}.exe",)
        located = None
        for name in lookup_names:
            located = which(name)
            if located:
                break
        if not located or Path(located).suffix.casefold() != ".exe":
            raise DevToolResolutionError(
                f"allowlisted tool '{tool}' could not be resolved to a direct .exe binary"
            )
        exe = _verify_regular_file(Path(located), platform_name="win32")
        return [str(exe), *rest]

    # POSIX (macOS / Linux): resolve bare tool to canonical regular executable
    located = which(tool)
    if not located and tool == "python":
        located = which("python3")
    if not located:
        raise DevToolResolutionError(f"allowlisted tool '{tool}' was not found on PATH")
    canonical = _verify_regular_file(Path(located), platform_name=plat)
    if not os.access(canonical, os.X_OK):
        raise DevToolResolutionError(f"resolved tool '{tool}' is not executable: {canonical}")
    return [str(canonical), *rest]
