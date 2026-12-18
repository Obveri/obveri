"""Read-only environment diagnostics for Obveri command surfaces."""

from __future__ import annotations

import shutil
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from . import __version__
from .broker_state import BrokerStateUnavailable, _reject_reparse_path
from .registry import RegistryUnavailable, _ensure_local_database_path

LauncherProbe = Callable[[str, str], dict[str, Any]]


def _probe_launcher(name: str, argument: str) -> dict[str, Any]:
    path = shutil.which(name)
    if path is None:
        return {
            "status": "BLOCK",
            "code": "LAUNCHER_NOT_FOUND",
            "detail": "launcher is not available on PATH",
            "path": None,
        }
    try:
        completed = subprocess.run(
            [path, argument],
            capture_output=True,
            check=False,
            encoding="utf-8",
            errors="replace",
            timeout=5,
        )
    except subprocess.TimeoutExpired:
        return {
            "status": "BLOCK",
            "code": "LAUNCHER_TIMEOUT",
            "detail": "launcher did not respond within five seconds",
            "path": path,
        }
    except OSError:
        return {
            "status": "BLOCK",
            "code": "LAUNCHER_EXECUTION_FAILED",
            "detail": "launcher could not be executed",
            "path": path,
        }
    if completed.returncode != 0:
        import_failure = (
            "modulenotfounderror" in completed.stderr.casefold()
            or "no module named" in completed.stderr.casefold()
        )
        return {
            "status": "BLOCK",
            "code": "BROKEN_ENTRY_POINT" if import_failure else "LAUNCHER_FAILED",
            "detail": (
                "launcher cannot import its package"
                if import_failure
                else f"launcher exited with status {completed.returncode}"
            ),
            "path": path,
        }
    if argument == "--version":
        identity_matches = completed.stdout.splitlines() == [f"{name} {__version__}"]
    else:
        lines = completed.stdout.splitlines()
        first_line = lines[0].casefold() if lines else ""
        expected_usage = f"usage: {name}".casefold()
        identity_matches = first_line == expected_usage or first_line.startswith(
            f"{expected_usage} "
        )
    if not identity_matches:
        return {
            "status": "BLOCK",
            "code": "LAUNCHER_IDENTITY_MISMATCH",
            "detail": "launcher output does not identify the expected command",
            "path": path,
        }
    return {
        "status": "PASS",
        "code": "LAUNCHER_OK",
        "detail": "launcher responded successfully",
        "path": path,
    }


def _check(name: str, status: str, detail: str, **evidence: Any) -> dict[str, Any]:
    result: dict[str, Any] = {"name": name, "status": status, "detail": detail}
    if evidence:
        result["evidence"] = evidence
    return result


def _check_local_path(
    name: str, value: str, *, registry: bool, platform_name: str
) -> dict[str, Any]:
    path = Path(value).expanduser().absolute()
    probe = path if registry else path / ".obveri-doctor-probe"
    try:
        _ensure_local_database_path(probe)
        _reject_reparse_path(path)
    except (OSError, RegistryUnavailable, BrokerStateUnavailable) as exc:
        return _check(name, "BLOCK", str(exc), path=str(path))
    if platform_name != "win32":
        return _check(
            name,
            "WARN",
            "path syntax is local but Obveri cannot attest mount locality on this platform",
            path=str(path),
            exists=path.exists(),
        )
    return _check(
        name,
        "PASS",
        "path is local and does not cross an observed reparse point",
        path=str(path),
        exists=path.exists(),
    )


def collect_doctor_report(
    *,
    registry_path: str | None = None,
    state_directory: str | None = None,
    receipt_directory: str | None = None,
    launcher_probe: LauncherProbe | None = None,
    platform_name: str | None = None,
) -> dict[str, Any]:
    """Inspect local readiness without creating or opening durable storage."""

    platform_name = platform_name or sys.platform
    checks = [
        _check(
            "package",
            "PASS",
            "Obveri package import succeeded",
            version=__version__,
        )
    ]
    if platform_name == "win32":
        checks.append(
            _check(
                "platform",
                "PASS",
                "Windows broker lifecycle is available as a trusted-user alpha",
                platform=platform_name,
                broker_lifecycle_supported=True,
            )
        )
    else:
        checks.append(
            _check(
                "platform",
                "WARN",
                "broker lifecycle is unsupported on this platform; query and admission only",
                platform=platform_name,
                broker_lifecycle_supported=False,
            )
        )

    probe = launcher_probe or _probe_launcher
    for launcher, argument in (
        ("obveri", "--version"),
        ("obveri-broker", "--help"),
    ):
        result = probe(launcher, argument)
        checks.append(
            _check(
                f"launcher:{launcher}",
                result["status"],
                result["detail"],
                code=result["code"],
                path=result["path"],
            )
        )

    requested_paths = (
        ("registry_path", registry_path, True),
        ("state_directory", state_directory, False),
        ("receipt_directory", receipt_directory, False),
    )
    for name, value, registry in requested_paths:
        if value is not None:
            checks.append(
                _check_local_path(
                    name,
                    value,
                    registry=registry,
                    platform_name=platform_name,
                )
            )

    summary = {
        status.lower(): sum(check["status"] == status for check in checks)
        for status in ("PASS", "WARN", "BLOCK")
    }
    summary["total"] = len(checks)
    return {
        "schema_version": 1,
        "ok": summary["block"] == 0,
        "summary": summary,
        "checks": checks,
        "read_only": True,
    }
