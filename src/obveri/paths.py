"""OS-local default path resolution for Obveri CLI and MCP surfaces."""

from __future__ import annotations

import os
import sys
from collections.abc import Mapping
from pathlib import Path

from .registry import RegistryUnavailable

REGISTRY_ENV_VAR = "OBVERI_REGISTRY"


def default_registry_path(
    *,
    platform_name: str | None = None,
    env: Mapping[str, str] | None = None,
) -> Path:
    """Return the default OS-local SQLite registry path without creating directories."""
    resolved_platform = platform_name or sys.platform
    resolved_env = os.environ if env is None else env

    override = (resolved_env.get(REGISTRY_ENV_VAR) or "").strip()
    if override:
        return Path(override).expanduser()

    if resolved_platform == "win32":
        local_app_data = (resolved_env.get("LOCALAPPDATA") or "").strip()
        if not local_app_data:
            raise RegistryUnavailable(
                "LOCALAPPDATA is unavailable; pass --registry <path> or set OBVERI_REGISTRY"
            )
        base = Path(local_app_data)
        if not base.is_absolute():
            raise RegistryUnavailable(
                "LOCALAPPDATA must be an absolute path; pass --registry <path> or set OBVERI_REGISTRY"
            )
        return base / "Obveri" / "resources.db"

    if resolved_platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "Obveri" / "resources.db"

    xdg_state = (resolved_env.get("XDG_STATE_HOME") or "").strip()
    if xdg_state:
        base = Path(xdg_state).expanduser()
        if not base.is_absolute():
            raise RegistryUnavailable(
                "XDG_STATE_HOME must be an absolute path; pass --registry <path> or set OBVERI_REGISTRY"
            )
        return base / "obveri" / "resources.db"
    return Path.home() / ".local" / "state" / "obveri" / "resources.db"


def resolve_registry_path(
    explicit: str | None,
    *,
    require_existing_when_default: bool = True,
    allow_os_default: bool = True,
    platform_name: str | None = None,
    env: Mapping[str, str] | None = None,
) -> tuple[Path, bool]:
    """Resolve explicit, OBVERI_REGISTRY, or OS-local default registry path."""
    if explicit is not None:
        cleaned = explicit.strip()
        if not cleaned:
            raise RegistryUnavailable("--registry path must not be empty")
        return Path(cleaned), True

    resolved_env = os.environ if env is None else env
    env_override = (resolved_env.get(REGISTRY_ENV_VAR) or "").strip()
    if env_override:
        path = Path(env_override).expanduser()
        if require_existing_when_default and not path.exists():
            raise RegistryUnavailable(
                f"OBVERI_REGISTRY does not exist at {path}; run `obveri init` or pass --registry <path>"
            )
        return path, False

    if not allow_os_default:
        raise RegistryUnavailable(
            "--registry is required for this command (or set OBVERI_REGISTRY after running `obveri init`)"
        )

    path = default_registry_path(platform_name=platform_name, env=resolved_env)
    if require_existing_when_default and not path.exists():
        raise RegistryUnavailable(
            f"default registry does not exist at {path}; run `obveri init` or pass --registry <path>"
        )
    return path, False
