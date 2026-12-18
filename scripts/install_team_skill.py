from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import uuid
from pathlib import Path
from typing import Any, Callable, Sequence


Runner = Callable[..., subprocess.CompletedProcess[str]]
ALLOWED_SKILLS = frozenset({"obveri"})
REPARSE_POINT_ATTRIBUTE = 0x400
COMMAND_TIMEOUT_SECONDS = 30


class HermesDiscoveryError(OSError):
    pass


class ProfileLockError(OSError):
    pass


class _ProfileLock:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.handle: Any | None = None

    def __enter__(self) -> "_ProfileLock":
        handle = self.path.open("a+b")
        try:
            handle.seek(0, os.SEEK_END)
            if handle.tell() == 0:
                handle.write(b"\0")
                handle.flush()
            handle.seek(0)
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as error:
            handle.close()
            raise ProfileLockError("another installer owns the profile lock") from error
        self.handle = handle
        return self

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        if self.handle is None:
            return
        try:
            self.handle.seek(0)
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(self.handle.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(self.handle.fileno(), fcntl.LOCK_UN)
        finally:
            self.handle.close()
            self.handle = None


def _is_redirect(path: Path) -> bool:
    try:
        attributes = getattr(path.lstat(), "st_file_attributes", 0)
    except OSError:
        return False
    return path.is_symlink() or bool(attributes & REPARSE_POINT_ATTRIBUTE)


def _has_redirected_component(path: Path) -> bool:
    current = Path(path.anchor)
    for part in path.parts[1:]:
        current /= part
        if (current.exists() or current.is_symlink()) and _is_redirect(current):
            return True
    return False


def _tree_snapshot(root: Path) -> dict[str, tuple[str, bytes]]:
    if not root.is_dir() or _is_redirect(root):
        raise ValueError("skill tree root is not a direct local directory")
    snapshot: dict[str, tuple[str, bytes]] = {}
    for path in sorted(root.rglob("*"), key=lambda item: item.relative_to(root).as_posix()):
        if _is_redirect(path):
            raise ValueError("skill tree contains a redirected entry")
        relative = path.relative_to(root).as_posix()
        if path.is_dir():
            snapshot[relative] = ("directory", b"")
        elif path.is_file():
            snapshot[relative] = ("file", path.read_bytes())
        else:
            raise ValueError("skill tree contains an unsupported entry")
    return snapshot


def _tree_digest(snapshot: dict[str, tuple[str, bytes]]) -> str:
    digest = hashlib.sha256()
    for relative, (kind, content) in sorted(snapshot.items()):
        content_digest = hashlib.sha256(content).hexdigest() if kind == "file" else ""
        digest.update(
            json.dumps([relative, kind, content_digest], separators=(",", ":")).encode("utf-8")
        )
        digest.update(b"\n")
    return digest.hexdigest()


def _atomic_write_json(path: Path, value: dict[str, Any]) -> None:
    temporary = path.with_name(f".{path.name}.tmp-{uuid.uuid4().hex}")
    try:
        with temporary.open("x", encoding="utf-8", newline="\n") as handle:
            json.dump(value, handle, sort_keys=True, separators=(",", ":"))
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def _safe_transaction_path(skills_root: Path, name: str, value: str, kind: str) -> Path:
    prefix = f".{name}.{kind}-"
    if Path(value).name != value or not value.startswith(prefix) or len(value) != len(prefix) + 32:
        raise ValueError("transaction journal path is invalid")
    suffix = value[len(prefix) :]
    if re.fullmatch(r"[0-9a-f]{32}", suffix) is None:
        raise ValueError("transaction journal token is invalid")
    return skills_root / value


def _remove_skill_tree(path: Path) -> None:
    if not path.exists() and not path.is_symlink():
        return
    if not path.is_dir() or _is_redirect(path):
        raise ValueError("transaction path is not a direct directory")
    shutil.rmtree(path)


def _strict_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise ValueError("duplicate JSON key")
        value[key] = item
    return value


def _recover_transaction(journal_path: Path, skills_root: Path) -> bool:
    if not journal_path.exists() and not journal_path.is_symlink():
        return True
    if _is_redirect(journal_path):
        return False
    try:
        journal = json.loads(
            journal_path.read_text(encoding="utf-8"),
            object_pairs_hook=_strict_json_object,
        )
        if (
            not isinstance(journal, dict)
            or set(journal) != {"schema_version", "token", "state", "entries"}
            or journal["schema_version"] != 1
            or not isinstance(journal["token"], str)
            or re.fullmatch(r"[0-9a-f]{32}", journal["token"]) is None
            or journal["state"] not in {"active", "verified"}
            or not isinstance(journal["entries"], list)
        ):
            return False
        seen: set[str] = set()
        parsed: list[tuple[dict[str, Any], Path, Path, Path | None]] = []
        for entry in journal["entries"]:
            if not isinstance(entry, dict) or set(entry) != {
                "name",
                "stage",
                "backup",
                "original_exists",
                "original_digest",
                "new_digest",
            }:
                return False
            name = entry["name"]
            if name not in ALLOWED_SKILLS or name in seen:
                return False
            seen.add(name)
            if (
                type(entry["original_exists"]) is not bool
                or not isinstance(entry["original_digest"], str)
                or not isinstance(entry["new_digest"], str)
                or re.fullmatch(r"[0-9a-f]{64}", entry["new_digest"]) is None
                or (
                    entry["original_exists"]
                    and re.fullmatch(r"[0-9a-f]{64}", entry["original_digest"]) is None
                )
                or (not entry["original_exists"] and entry["original_digest"] != "")
            ):
                return False
            target = skills_root / name
            stage = _safe_transaction_path(skills_root, name, entry["stage"], "install")
            backup_value = entry["backup"]
            if entry["original_exists"]:
                if not isinstance(backup_value, str):
                    return False
                backup = _safe_transaction_path(skills_root, name, backup_value, "backup")
            elif backup_value is not None:
                return False
            else:
                backup = None
            parsed.append((entry, target, stage, backup))

        plans: list[
            tuple[
                dict[str, Any],
                Path,
                Path,
                Path | None,
                str | None,
                str | None,
            ]
        ] = []
        for entry, target, stage, backup in parsed:
            if stage.exists() or stage.is_symlink():
                _tree_snapshot(stage)
            target_digest = (
                _tree_digest(_tree_snapshot(target))
                if target.exists() or target.is_symlink()
                else None
            )
            backup_digest = (
                _tree_digest(_tree_snapshot(backup))
                if backup is not None and (backup.exists() or backup.is_symlink())
                else None
            )
            if journal["state"] == "verified":
                if target_digest != entry["new_digest"]:
                    return False
                if entry["original_exists"]:
                    if backup_digest not in {None, entry["original_digest"]}:
                        return False
                elif backup_digest is not None:
                    return False
            elif entry["original_exists"]:
                if backup_digest is None:
                    if target_digest != entry["original_digest"]:
                        return False
                elif (
                    backup_digest != entry["original_digest"]
                    or target_digest not in {None, entry["new_digest"]}
                ):
                    return False
            elif backup_digest is not None or target_digest not in {
                None,
                entry["new_digest"],
            }:
                return False
            plans.append((entry, target, stage, backup, target_digest, backup_digest))

        for entry, target, stage, backup, target_digest, backup_digest in plans:
            _remove_skill_tree(stage)
            if journal["state"] == "verified":
                if backup_digest is not None and backup is not None:
                    _remove_skill_tree(backup)
                continue
            if entry["original_exists"] and backup_digest is not None and backup is not None:
                if target_digest is not None:
                    _remove_skill_tree(target)
                backup.replace(target)
            elif not entry["original_exists"] and target_digest is not None:
                _remove_skill_tree(target)
        journal_path.unlink()
        return True
    except (OSError, TypeError, ValueError, UnicodeError, json.JSONDecodeError):
        return False


def _enabled_local_skills(output: str) -> set[str]:
    enabled: set[str] = set()
    for line in output.splitlines():
        stripped = line.strip()
        if not (
            (stripped.startswith("│") and stripped.endswith("│"))
            or (stripped.startswith("|") and stripped.endswith("|"))
        ):
            continue
        separator = "│" if stripped.startswith("│") else "|"
        columns = [column.strip() for column in stripped.strip(separator).split(separator)]
        if (
            len(columns) == 5
            and columns[0] != "Name"
            and columns[2] == "local"
            and columns[3] == "local"
            and columns[4] == "enabled"
        ):
            enabled.add(columns[0])
    return enabled


def _normalized_path(value: Path | str) -> str:
    return os.path.normcase(os.path.abspath(os.fspath(value)))


def _doctor_result(
    *,
    registry: Path,
    state_dir: Path,
    receipt_dir: Path,
    doctor_command: Sequence[str],
    runner: Runner,
) -> tuple[int, dict[str, Any]]:
    command = [
        *doctor_command,
        "doctor",
        "--registry",
        str(registry),
        "--state-dir",
        str(state_dir),
        "--receipt-dir",
        str(receipt_dir),
    ]
    try:
        completed = runner(
            command,
            capture_output=True,
            text=True,
            check=False,
            timeout=COMMAND_TIMEOUT_SECONDS,
        )
        report = json.loads(completed.stdout)
    except (
        OSError,
        subprocess.SubprocessError,
        UnicodeError,
        json.JSONDecodeError,
        TypeError,
        ValueError,
    ):
        return 2, {"ready": False, "code": "DOCTOR_UNAVAILABLE"}

    if not isinstance(report, dict) or set(report) != {
        "schema_version",
        "ok",
        "summary",
        "checks",
        "read_only",
    }:
        return 2, {"ready": False, "code": "DOCTOR_INVALID"}
    summary = report.get("summary")
    counts = ("pass", "warn", "block", "total")
    if (
        report.get("schema_version") != 1
        or not isinstance(report.get("ok"), bool)
        or report.get("read_only") is not True
        or not isinstance(report.get("checks"), list)
        or not isinstance(summary, dict)
        or set(summary) != {"pass", "warn", "block", "total"}
        or any(
            isinstance(summary.get(name), bool)
            or not isinstance(summary.get(name), int)
            or summary[name] < 0
            for name in counts
        )
        or summary["total"] != summary["pass"] + summary["warn"] + summary["block"]
    ):
        return 2, {"ready": False, "code": "DOCTOR_INVALID"}
    checks = report["checks"]
    if any(
        not isinstance(check, dict)
        or not isinstance(check.get("name"), str)
        or not check["name"]
        or not isinstance(check.get("detail"), str)
        or check.get("status") not in {"PASS", "WARN", "BLOCK"}
        for check in checks
    ):
        return 2, {"ready": False, "code": "DOCTOR_INVALID"}
    check_names = [check["name"] for check in checks]
    observed_counts = {
        "pass": sum(check["status"] == "PASS" for check in checks),
        "warn": sum(check["status"] == "WARN" for check in checks),
        "block": sum(check["status"] == "BLOCK" for check in checks),
        "total": len(checks),
    }
    if len(set(check_names)) != len(check_names) or observed_counts != summary:
        return 2, {"ready": False, "code": "DOCTOR_INVALID"}
    expected_paths = {
        "registry_path": registry,
        "state_directory": state_dir,
        "receipt_directory": receipt_dir,
    }
    checks_by_name = {check["name"]: check for check in checks}
    for name, expected_path in expected_paths.items():
        check = checks_by_name.get(name)
        evidence = check.get("evidence") if isinstance(check, dict) else None
        if (
            not isinstance(evidence, dict)
            or not isinstance(evidence.get("path"), str)
            or _normalized_path(evidence["path"]) != _normalized_path(expected_path)
        ):
            return 2, {"ready": False, "code": "DOCTOR_INVALID"}
    if report["ok"] is not (summary["block"] == 0):
        return 2, {"ready": False, "code": "DOCTOR_INVALID"}
    if completed.returncode != 0 or report["ok"] is not True or summary["block"] != 0:
        return 2, {"ready": False, "code": "DOCTOR_BLOCKED"}
    return 0, {"ready": True, "code": "DOCTOR_READY", "doctor_summary": summary}


def _install_team_skill_locked(
    *,
    source_root: Path,
    hermes_home: Path,
    registry: Path,
    state_dir: Path,
    receipt_dir: Path,
    skill_names: Sequence[str] = ("obveri",),
    replace: bool = False,
    doctor_command: Sequence[str] = ("obveri",),
    hermes_command: Sequence[str] = ("hermes",),
    runner: Runner = subprocess.run,
) -> tuple[int, dict[str, Any]]:
    required_paths = (source_root, hermes_home, registry, state_dir, receipt_dir)
    skills_root = hermes_home / "skills"
    if (
        any(not path.is_absolute() for path in required_paths)
        or not source_root.is_dir()
        or not hermes_home.is_dir()
        or _has_redirected_component(hermes_home)
        or ((skills_root.exists() or skills_root.is_symlink()) and _is_redirect(skills_root))
        or not skill_names
        or len(set(skill_names)) != len(skill_names)
    ):
        return 2, {"ready": False, "code": "INVALID_PATH"}

    journal_path = hermes_home / ".obveri-team-skill-journal.json"
    if not _recover_transaction(journal_path, skills_root):
        return 2, {"ready": False, "code": "RECOVERY_FAILED"}

    doctor_code, doctor = _doctor_result(
        registry=registry,
        state_dir=state_dir,
        receipt_dir=receipt_dir,
        doctor_command=doctor_command,
        runner=runner,
    )
    if doctor_code != 0:
        return doctor_code, doctor

    skills_root.mkdir(parents=True, exist_ok=True)
    installed: list[dict[str, str]] = []
    expected_snapshots: dict[Path, dict[str, tuple[str, bytes]]] = {}
    created_targets: list[Path] = []
    staged_paths: list[Path] = []
    backups: dict[Path, Path] = {}
    backup_snapshots: dict[Path, dict[str, tuple[str, bytes]]] = {}
    transaction: dict[str, Any] = {
        "schema_version": 1,
        "token": uuid.uuid4().hex,
        "state": "active",
        "entries": [],
    }

    def persist_transaction() -> None:
        _atomic_write_json(journal_path, transaction)

    def rollback() -> bool:
        restored = True
        for stage in reversed(staged_paths):
            try:
                if stage.exists():
                    shutil.rmtree(stage)
            except OSError:
                restored = False
        for target in reversed(created_targets):
            try:
                if target.exists():
                    shutil.rmtree(target)
            except OSError:
                restored = False
        for target, backup in reversed(tuple(backups.items())):
            if not backup.exists():
                restored = False
                continue
            if target.exists():
                restored = False
                continue
            try:
                backup.replace(target)
            except OSError:
                restored = False
        for stage in staged_paths:
            if stage.exists():
                restored = False
        for target in created_targets:
            if target in backups:
                try:
                    if backups[target].exists() or _tree_snapshot(target) != backup_snapshots[target]:
                        restored = False
                except (OSError, ValueError):
                    restored = False
            elif target.exists():
                restored = False
        if restored:
            try:
                journal_path.unlink()
            except FileNotFoundError:
                pass
            except OSError:
                restored = False
        return restored

    def blocked_result(code: str) -> tuple[int, dict[str, Any]]:
        return 2, {"ready": False, "code": code if rollback() else "ROLLBACK_FAILED"}

    try:
        for name in skill_names:
            if name not in ALLOWED_SKILLS:
                raise ValueError("unsupported skill name")
            source = source_root / "skills" / name
            skill_file = source / "SKILL.md"
            if not skill_file.is_file():
                raise ValueError("reviewed skill source is unavailable")
            source_snapshot = _tree_snapshot(source)
            target = skills_root / name
            expected_snapshots[target] = source_snapshot
            if target.exists() and (not target.is_dir() or _is_redirect(target)):
                raise ValueError("skill target must be a direct local directory")
            source_bytes = source_snapshot["SKILL.md"][1]
            match = re.search(rb"(?m)^version: ([0-9]+\.[0-9]+\.[0-9]+)\r?$", source_bytes)
            if match is None:
                raise ValueError("skill version is missing or malformed")
            current_snapshot: dict[str, tuple[str, bytes]] | None = None
            if target.exists():
                current_snapshot = _tree_snapshot(target)
                if current_snapshot == source_snapshot:
                    installed.append(
                        {
                            "name": name,
                            "version": match.group(1).decode("ascii"),
                            "status": "unchanged",
                            "sha256": hashlib.sha256(source_bytes).hexdigest(),
                        }
                    )
                    continue
                if not replace:
                    raise FileExistsError("skill target already exists")

            stage = skills_root / f".{name}.install-{uuid.uuid4().hex}"
            backup = (
                skills_root / f".{name}.backup-{uuid.uuid4().hex}"
                if current_snapshot is not None
                else None
            )
            transaction["entries"].append(
                {
                    "name": name,
                    "stage": stage.name,
                    "backup": backup.name if backup is not None else None,
                    "original_exists": current_snapshot is not None,
                    "original_digest": (
                        _tree_digest(current_snapshot) if current_snapshot is not None else ""
                    ),
                    "new_digest": _tree_digest(source_snapshot),
                }
            )
            persist_transaction()
            staged_paths.append(stage)
            shutil.copytree(source, stage)
            staged_snapshot = _tree_snapshot(stage)
            if source_snapshot != staged_snapshot:
                raise OSError("staged skill differs from reviewed source")

            status = "installed"
            if current_snapshot is not None and backup is not None:
                backup_snapshots[target] = current_snapshot
                target.replace(backup)
                backups[target] = backup
                status = "replaced"
            stage.replace(target)
            staged_paths.remove(stage)
            created_targets.append(target)
            installed.append(
                {
                    "name": name,
                    "version": match.group(1).decode("ascii"),
                    "status": status,
                    "sha256": hashlib.sha256(source_bytes).hexdigest(),
                }
            )

        environment = os.environ.copy()
        environment["HERMES_HOME"] = str(hermes_home)
        try:
            discovered = runner(
                [
                    *hermes_command,
                    "skills",
                    "list",
                    "--source",
                    "local",
                    "--enabled-only",
                ],
                capture_output=True,
                text=True,
                check=False,
                env=environment,
                timeout=COMMAND_TIMEOUT_SECONDS,
            )
        except (OSError, subprocess.SubprocessError, TypeError, ValueError) as error:
            raise HermesDiscoveryError("Hermes discovery command failed") from error
        enabled_local = _enabled_local_skills(discovered.stdout)
        missing = [item["name"] for item in installed if item["name"] not in enabled_local]
        if discovered.returncode != 0 or missing:
            raise HermesDiscoveryError("Hermes did not discover every installed skill")
        for target, expected_snapshot in expected_snapshots.items():
            if _tree_snapshot(target) != expected_snapshot:
                raise OSError("installed skill changed during Hermes discovery")
        if transaction["entries"]:
            transaction["state"] = "verified"
            persist_transaction()
            for target, expected_snapshot in expected_snapshots.items():
                if _tree_snapshot(target) != expected_snapshot:
                    raise OSError("installed skill changed after verified transaction persistence")
    except HermesDiscoveryError:
        return blocked_result("HERMES_DISCOVERY_FAILED")
    except FileExistsError:
        return blocked_result("TARGET_EXISTS")
    except (OSError, TypeError, ValueError):
        return blocked_result("SKILL_INSTALL_BLOCKED")

    cleanup_failed = False
    for target, expected_snapshot in expected_snapshots.items():
        try:
            if _tree_snapshot(target) != expected_snapshot:
                cleanup_failed = True
        except (OSError, ValueError):
            cleanup_failed = True
    for target, backup in backups.items():
        try:
            if _tree_snapshot(backup) != backup_snapshots[target]:
                cleanup_failed = True
        except (OSError, ValueError):
            cleanup_failed = True
    if not cleanup_failed:
        for backup in backups.values():
            try:
                if backup.exists():
                    shutil.rmtree(backup)
            except OSError:
                cleanup_failed = True
            if backup.exists():
                cleanup_failed = True
    if transaction["entries"] and not cleanup_failed:
        try:
            journal_path.unlink()
        except OSError:
            cleanup_failed = True
    if cleanup_failed:
        return 2, {
            "ready": False,
            "code": "BACKUP_CLEANUP_FAILED",
            "doctor_summary": doctor["doctor_summary"],
            "skills": installed,
        }

    return 0, {
        "ready": True,
        "code": "TEAM_SKILL_READY",
        "doctor_summary": doctor["doctor_summary"],
        "skills": installed,
    }


def install_team_skill(
    *,
    source_root: Path,
    hermes_home: Path,
    registry: Path,
    state_dir: Path,
    receipt_dir: Path,
    skill_names: Sequence[str] = ("obveri",),
    replace: bool = False,
    doctor_command: Sequence[str] = ("obveri",),
    hermes_command: Sequence[str] = ("hermes",),
    runner: Runner = subprocess.run,
) -> tuple[int, dict[str, Any]]:
    required_paths = (source_root, hermes_home, registry, state_dir, receipt_dir)
    skills_root = hermes_home / "skills"
    lock_path = hermes_home / ".obveri-team-skill.lock"
    if (
        any(not path.is_absolute() for path in required_paths)
        or not source_root.is_dir()
        or not hermes_home.is_dir()
        or _has_redirected_component(hermes_home)
        or ((skills_root.exists() or skills_root.is_symlink()) and _is_redirect(skills_root))
        or ((lock_path.exists() or lock_path.is_symlink()) and _is_redirect(lock_path))
        or not skill_names
        or len(set(skill_names)) != len(skill_names)
    ):
        return 2, {"ready": False, "code": "INVALID_PATH"}
    try:
        with _ProfileLock(lock_path):
            return _install_team_skill_locked(
                source_root=source_root,
                hermes_home=hermes_home,
                registry=registry,
                state_dir=state_dir,
                receipt_dir=receipt_dir,
                skill_names=skill_names,
                replace=replace,
                doctor_command=doctor_command,
                hermes_command=hermes_command,
                runner=runner,
            )
    except ProfileLockError:
        return 2, {"ready": False, "code": "INSTALL_BUSY"}
    except OSError:
        return 2, {"ready": False, "code": "FILESYSTEM_ERROR"}


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Install and verify reviewed Obveri Hermes skills")
    parser.add_argument(
        "--source-root",
        type=Path,
        default=Path(__file__).resolve().parents[1],
        help="absolute path to the reviewed Obveri source checkout",
    )
    parser.add_argument("--hermes-home", type=Path, required=True)
    parser.add_argument("--registry", type=Path, required=True)
    parser.add_argument("--state-dir", type=Path, required=True)
    parser.add_argument("--receipt-dir", type=Path, required=True)
    parser.add_argument("--skill", action="append", choices=sorted(ALLOWED_SKILLS))
    parser.add_argument("--replace", action="store_true")
    parser.add_argument("--doctor-executable", default="obveri")
    parser.add_argument("--hermes-executable", default="hermes")
    args = parser.parse_args(argv)
    code, result = install_team_skill(
        source_root=args.source_root,
        hermes_home=args.hermes_home,
        registry=args.registry,
        state_dir=args.state_dir,
        receipt_dir=args.receipt_dir,
        skill_names=tuple(args.skill or ("obveri",)),
        replace=args.replace,
        doctor_command=(args.doctor_executable,),
        hermes_command=(args.hermes_executable,),
    )
    print(json.dumps(result, sort_keys=True))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
