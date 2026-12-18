from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "install_team_skill.py"


def _path_bound_doctor_checks(
    registry: Path, state_dir: Path, receipt_dir: Path, *, blocked: bool = False
) -> list[dict[str, object]]:
    checks: list[dict[str, object]] = [
        {
            "name": f"check-{index}",
            "status": "BLOCK" if blocked and index == 0 else "PASS",
            "detail": "ready",
        }
        for index in range(6)
    ]
    checks.extend(
        {"name": name, "status": "PASS", "detail": "local", "evidence": {"path": str(path)}}
        for name, path in (
            ("registry_path", registry),
            ("state_directory", state_dir),
            ("receipt_directory", receipt_dir),
        )
    )
    return checks


def _test_tree_digest(root: Path) -> str:
    digest = hashlib.sha256()
    for path in sorted(root.rglob("*"), key=lambda item: item.relative_to(root).as_posix()):
        relative = path.relative_to(root).as_posix()
        kind = "directory" if path.is_dir() else "file"
        content_digest = hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else ""
        digest.update(
            json.dumps([relative, kind, content_digest], separators=(",", ":")).encode("utf-8")
        )
        digest.update(b"\n")
    return digest.hexdigest()


def _load_installer():
    spec = importlib.util.spec_from_file_location("install_team_skill", SCRIPT)
    if spec is None or spec.loader is None:
        raise AssertionError(f"unable to load installer: {SCRIPT}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TeamSkillInstallerTests(unittest.TestCase):
    def test_recovery_journal_rejects_duplicate_json_keys_without_mutation(self) -> None:
        installer = _load_installer()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            skills_root = root / "skills"
            target = skills_root / "obveri"
            target.mkdir(parents=True)
            skill_file = target / "SKILL.md"
            skill_file.write_text("reviewed-old\n", encoding="utf-8")
            journal = root / ".obveri-team-skill-journal.json"
            journal.write_text(
                '{"schema_version":1,"token":"' + "a" * 32
                + '","state":"active","state":"verified","entries":[]}\n',
                encoding="utf-8",
            )

            self.assertFalse(installer._recover_transaction(journal, skills_root))
            self.assertEqual(skill_file.read_text(encoding="utf-8"), "reviewed-old\n")
            self.assertTrue(journal.is_file())

    def test_discovery_accepts_only_exact_enabled_local_table_rows(self) -> None:
        installer = _load_installer()
        self.assertEqual(
            installer._enabled_local_skills("diagnostic: obveri local enabled but stale\n"),
            set(),
        )
        self.assertEqual(
            installer._enabled_local_skills("│ obveri │ │ local │ local │ enabled │\n"),
            {"obveri"},
        )
        self.assertEqual(
            installer._enabled_local_skills("│ obveri │ │ hub │ curated │ enabled │\n"),
            set(),
        )

    def test_interrupted_replace_is_recovered_on_next_run(self) -> None:
        installer = _load_installer()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            hermes_home = root / "hermes"
            target = hermes_home / "skills" / "obveri"
            target.mkdir(parents=True)
            (target / "SKILL.md").write_text("reviewed-old\n", encoding="utf-8")

            def doctor_only(command, **kwargs):
                return subprocess.CompletedProcess(
                    command,
                    0,
                    stdout=json.dumps(
                        {
                            "schema_version": 1,
                            "ok": True,
                            "read_only": True,
                            "summary": {"pass": 9, "warn": 0, "block": 0, "total": 9},
                            "checks": _path_bound_doctor_checks(
                                root / "registry.sqlite", root / "state", root / "receipts"
                            ),
                        }
                    ),
                    stderr="",
                )

            real_replace = Path.replace

            def interrupt_stage_replace(path, destination):
                if path.name.startswith(".obveri.install-"):
                    raise KeyboardInterrupt("simulated process interruption")
                return real_replace(path, destination)

            with mock.patch.object(Path, "replace", new=interrupt_stage_replace):
                with self.assertRaises(KeyboardInterrupt):
                    installer.install_team_skill(
                        source_root=ROOT,
                        hermes_home=hermes_home,
                        registry=root / "registry.sqlite",
                        state_dir=root / "state",
                        receipt_dir=root / "receipts",
                        replace=True,
                        runner=doctor_only,
                    )

            journal = hermes_home / ".obveri-team-skill-journal.json"
            self.assertTrue(journal.is_file())
            self.assertFalse(target.exists())
            self.assertEqual(len(list((hermes_home / "skills").glob(".obveri.backup-*"))), 1)

            code, result = installer.install_team_skill(
                source_root=ROOT,
                hermes_home=hermes_home,
                registry=root / "registry.sqlite",
                state_dir=root / "state",
                receipt_dir=root / "receipts",
                runner=doctor_only,
            )

            self.assertEqual(code, 2)
            self.assertEqual(result["code"], "TARGET_EXISTS")
            self.assertEqual((target / "SKILL.md").read_text(encoding="utf-8"), "reviewed-old\n")
            self.assertFalse(journal.exists())
            self.assertEqual(list((hermes_home / "skills").glob(".obveri.backup-*")), [])
            self.assertEqual(list((hermes_home / "skills").glob(".obveri.install-*")), [])

    def test_active_crash_journal_restores_old_target_before_new_transaction(self) -> None:
        installer = _load_installer()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            hermes_home = root / "hermes"
            skills_root = hermes_home / "skills"
            target = skills_root / "obveri"
            backup = skills_root / (".obveri.backup-" + "b" * 32)
            stage = skills_root / (".obveri.install-" + "c" * 32)
            skills_root.mkdir(parents=True)
            shutil.copytree(ROOT / "skills" / "obveri", target)
            backup.mkdir()
            stage.mkdir()
            (backup / "SKILL.md").write_text("reviewed-old\n", encoding="utf-8")
            (stage / "SKILL.md").write_text("partial-stage\n", encoding="utf-8")
            journal = hermes_home / ".obveri-team-skill-journal.json"
            journal.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "token": "a" * 32,
                        "state": "active",
                        "entries": [
                            {
                                "name": "obveri",
                                "stage": stage.name,
                                "backup": backup.name,
                                "original_exists": True,
                                "original_digest": _test_tree_digest(backup),
                                "new_digest": _test_tree_digest(ROOT / "skills" / "obveri"),
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )

            def doctor_only(command, **kwargs):
                return subprocess.CompletedProcess(
                    command,
                    0,
                    stdout=json.dumps(
                        {
                            "schema_version": 1,
                            "ok": True,
                            "read_only": True,
                            "summary": {"pass": 9, "warn": 0, "block": 0, "total": 9},
                            "checks": _path_bound_doctor_checks(
                                root / "registry.sqlite", root / "state", root / "receipts"
                            ),
                        }
                    ),
                    stderr="",
                )

            code, result = installer.install_team_skill(
                source_root=ROOT,
                hermes_home=hermes_home,
                registry=root / "registry.sqlite",
                state_dir=root / "state",
                receipt_dir=root / "receipts",
                runner=doctor_only,
            )

            self.assertEqual(code, 2)
            self.assertEqual(result["code"], "TARGET_EXISTS")
            self.assertEqual((target / "SKILL.md").read_text(encoding="utf-8"), "reviewed-old\n")
            self.assertFalse(backup.exists())
            self.assertFalse(stage.exists())
            self.assertFalse(journal.exists())

    def test_active_crash_is_recovered_before_blocked_doctor(self) -> None:
        installer = _load_installer()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            hermes_home = root / "hermes"
            skills_root = hermes_home / "skills"
            target = skills_root / "obveri"
            backup = skills_root / (".obveri.backup-" + "b" * 32)
            stage = skills_root / (".obveri.install-" + "c" * 32)
            skills_root.mkdir(parents=True)
            shutil.copytree(ROOT / "skills" / "obveri", target)
            backup.mkdir()
            stage.mkdir()
            (backup / "SKILL.md").write_text("reviewed-old\n", encoding="utf-8")
            (stage / "SKILL.md").write_text("partial-stage\n", encoding="utf-8")
            journal = hermes_home / ".obveri-team-skill-journal.json"
            journal.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "token": "a" * 32,
                        "state": "active",
                        "entries": [
                            {
                                "name": "obveri",
                                "stage": stage.name,
                                "backup": backup.name,
                                "original_exists": True,
                                "original_digest": _test_tree_digest(backup),
                                "new_digest": _test_tree_digest(ROOT / "skills" / "obveri"),
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )

            def blocked_doctor(command, **kwargs):
                return subprocess.CompletedProcess(
                    command,
                    2,
                    stdout=json.dumps(
                        {
                            "schema_version": 1,
                            "ok": False,
                            "read_only": True,
                            "summary": {"pass": 8, "warn": 0, "block": 1, "total": 9},
                            "checks": _path_bound_doctor_checks(
                                root / "registry.sqlite",
                                root / "state",
                                root / "receipts",
                                blocked=True,
                            ),
                        }
                    ),
                    stderr="",
                )

            code, result = installer.install_team_skill(
                source_root=ROOT,
                hermes_home=hermes_home,
                registry=root / "registry.sqlite",
                state_dir=root / "state",
                receipt_dir=root / "receipts",
                runner=blocked_doctor,
            )

            self.assertEqual(code, 2)
            self.assertEqual(result["code"], "DOCTOR_BLOCKED")
            self.assertEqual((target / "SKILL.md").read_text(encoding="utf-8"), "reviewed-old\n")
            self.assertFalse(backup.exists())
            self.assertFalse(stage.exists())
            self.assertFalse(journal.exists())

    def test_live_target_is_revalidated_after_discovery_before_commit(self) -> None:
        installer = _load_installer()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            hermes_home = root / "hermes"
            target = hermes_home / "skills" / "obveri"
            target.mkdir(parents=True)
            (target / "SKILL.md").write_text("reviewed-old\n", encoding="utf-8")

            def tampering_discovery(command, **kwargs):
                if command[0] == "obveri":
                    return subprocess.CompletedProcess(
                        command,
                        0,
                        stdout=json.dumps(
                            {
                                "schema_version": 1,
                                "ok": True,
                                "read_only": True,
                                "summary": {"pass": 9, "warn": 0, "block": 0, "total": 9},
                                "checks": _path_bound_doctor_checks(
                                    root / "registry.sqlite", root / "state", root / "receipts"
                                ),
                            }
                        ),
                        stderr="",
                    )
                (target / "SKILL.md").write_text("tampered during discovery\n", encoding="utf-8")
                return subprocess.CompletedProcess(
                    command,
                    0,
                    stdout="│ obveri │ │ local │ local │ enabled │\n",
                    stderr="",
                )

            code, result = installer.install_team_skill(
                source_root=ROOT,
                hermes_home=hermes_home,
                registry=root / "registry.sqlite",
                state_dir=root / "state",
                receipt_dir=root / "receipts",
                replace=True,
                runner=tampering_discovery,
            )

            self.assertEqual(code, 2)
            self.assertEqual(result["code"], "SKILL_INSTALL_BLOCKED")
            self.assertEqual((target / "SKILL.md").read_text(encoding="utf-8"), "reviewed-old\n")
            self.assertFalse((hermes_home / ".obveri-team-skill-journal.json").exists())

    def test_live_target_is_revalidated_after_verified_journal_persistence(self) -> None:
        installer = _load_installer()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            hermes_home = root / "hermes"
            target = hermes_home / "skills" / "obveri"
            target.mkdir(parents=True)
            (target / "SKILL.md").write_text("reviewed-old\n", encoding="utf-8")

            def ready_runner(command, **kwargs):
                if command[0] == "obveri":
                    return subprocess.CompletedProcess(
                        command,
                        0,
                        stdout=json.dumps(
                            {
                                "schema_version": 1,
                                "ok": True,
                                "read_only": True,
                                "summary": {"pass": 9, "warn": 0, "block": 0, "total": 9},
                                "checks": _path_bound_doctor_checks(
                                    root / "registry.sqlite", root / "state", root / "receipts"
                                ),
                            }
                        ),
                        stderr="",
                    )
                return subprocess.CompletedProcess(
                    command,
                    0,
                    stdout="│ obveri │ │ local │ local │ enabled │\n",
                    stderr="",
                )

            real_atomic_write = installer._atomic_write_json

            def tamper_after_verified_persistence(path, payload):
                real_atomic_write(path, payload)
                if payload.get("state") == "verified":
                    (target / "SKILL.md").write_text(
                        "tampered after verified persistence\n", encoding="utf-8"
                    )

            with mock.patch.object(
                installer, "_atomic_write_json", side_effect=tamper_after_verified_persistence
            ):
                code, result = installer.install_team_skill(
                    source_root=ROOT,
                    hermes_home=hermes_home,
                    registry=root / "registry.sqlite",
                    state_dir=root / "state",
                    receipt_dir=root / "receipts",
                    replace=True,
                    runner=ready_runner,
                )

            self.assertEqual(code, 2)
            self.assertEqual(result["code"], "SKILL_INSTALL_BLOCKED")
            self.assertEqual((target / "SKILL.md").read_text(encoding="utf-8"), "reviewed-old\n")
            self.assertFalse((hermes_home / ".obveri-team-skill-journal.json").exists())
            self.assertFalse(tuple((hermes_home / "skills").glob(".obveri.backup-*")))

    def test_target_change_before_backup_cleanup_preserves_recovery_evidence(self) -> None:
        installer = _load_installer()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            hermes_home = root / "hermes"
            target = hermes_home / "skills" / "obveri"
            target.mkdir(parents=True)
            (target / "SKILL.md").write_text("reviewed-old\n", encoding="utf-8")

            def ready_runner(command, **kwargs):
                if command[0] == "obveri":
                    return subprocess.CompletedProcess(
                        command,
                        0,
                        stdout=json.dumps(
                            {
                                "schema_version": 1,
                                "ok": True,
                                "read_only": True,
                                "summary": {"pass": 9, "warn": 0, "block": 0, "total": 9},
                                "checks": _path_bound_doctor_checks(
                                    root / "registry.sqlite", root / "state", root / "receipts"
                                ),
                            }
                        ),
                        stderr="",
                    )
                return subprocess.CompletedProcess(
                    command,
                    0,
                    stdout="│ obveri │ │ local │ local │ enabled │\n",
                    stderr="",
                )

            real_snapshot = installer._tree_snapshot
            target_snapshots = 0

            def tamper_at_cleanup(path):
                nonlocal target_snapshots
                if Path(path) == target:
                    target_snapshots += 1
                    if target_snapshots == 4:
                        (target / "SKILL.md").write_text(
                            "tampered before cleanup\n", encoding="utf-8"
                        )
                return real_snapshot(path)

            with mock.patch.object(installer, "_tree_snapshot", side_effect=tamper_at_cleanup):
                code, result = installer.install_team_skill(
                    source_root=ROOT,
                    hermes_home=hermes_home,
                    registry=root / "registry.sqlite",
                    state_dir=root / "state",
                    receipt_dir=root / "receipts",
                    replace=True,
                    runner=ready_runner,
                )

            self.assertEqual(target_snapshots, 4)
            self.assertEqual(code, 2)
            self.assertEqual(result["code"], "BACKUP_CLEANUP_FAILED")
            self.assertEqual(
                (target / "SKILL.md").read_text(encoding="utf-8"),
                "tampered before cleanup\n",
            )
            backups = tuple((hermes_home / "skills").glob(".obveri.backup-*"))
            self.assertEqual(len(backups), 1)
            self.assertEqual(
                (backups[0] / "SKILL.md").read_text(encoding="utf-8"),
                "reviewed-old\n",
            )
            journal = hermes_home / ".obveri-team-skill-journal.json"
            self.assertTrue(journal.is_file())
            self.assertEqual(json.loads(journal.read_text(encoding="utf-8"))["state"], "verified")

    def test_lock_open_failure_returns_structured_filesystem_blocker(self) -> None:
        installer = _load_installer()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            hermes_home = root / "hermes"
            hermes_home.mkdir()
            (hermes_home / ".obveri-team-skill.lock").mkdir()

            try:
                code, result = installer.install_team_skill(
                    source_root=ROOT,
                    hermes_home=hermes_home,
                    registry=root / "registry.sqlite",
                    state_dir=root / "state",
                    receipt_dir=root / "receipts",
                )
            except OSError as error:
                self.fail(f"filesystem error escaped instead of returning JSON-safe evidence: {error}")

            self.assertEqual(code, 2)
            self.assertEqual(result["code"], "FILESYSTEM_ERROR")

    def test_recovery_preserves_unowned_target_when_original_was_absent(self) -> None:
        installer = _load_installer()
        with tempfile.TemporaryDirectory() as directory:
            skills_root = Path(directory).resolve() / "skills"
            skills_root.mkdir()
            target = skills_root / "obveri"
            target.mkdir()
            (target / "SKILL.md").write_text("legitimate-later-content\n", encoding="utf-8")
            journal = Path(directory).resolve() / "journal.json"
            journal.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "token": "9" * 32,
                        "state": "active",
                        "entries": [
                            {
                                "name": "obveri",
                                "stage": ".obveri.install-" + "9" * 32,
                                "backup": None,
                                "original_exists": False,
                                "original_digest": "",
                                "new_digest": hashlib.sha256(b"reviewed-new").hexdigest(),
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )

            self.assertFalse(installer._recover_transaction(journal, skills_root))
            self.assertEqual(
                (target / "SKILL.md").read_text(encoding="utf-8"),
                "legitimate-later-content\n",
            )
            self.assertTrue(journal.exists())

    def test_recovery_rejects_duplicate_skill_entries_before_mutation(self) -> None:
        installer = _load_installer()
        with tempfile.TemporaryDirectory() as directory:
            skills_root = Path(directory).resolve() / "skills"
            skills_root.mkdir()
            target = skills_root / "obveri"
            target.mkdir()
            (target / "SKILL.md").write_text("reviewed-new\n", encoding="utf-8")
            digest = installer._tree_digest(installer._tree_snapshot(target))
            entry = {
                "name": "obveri",
                "stage": ".obveri.install-" + "8" * 32,
                "backup": None,
                "original_exists": False,
                "original_digest": "",
                "new_digest": digest,
            }
            journal = Path(directory).resolve() / "journal.json"
            journal.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "token": "8" * 32,
                        "state": "active",
                        "entries": [entry, dict(entry)],
                    }
                ),
                encoding="utf-8",
            )

            self.assertFalse(installer._recover_transaction(journal, skills_root))
            self.assertEqual(
                (target / "SKILL.md").read_text(encoding="utf-8"),
                "reviewed-new\n",
            )
            self.assertTrue(journal.exists())

    def test_busy_profile_lock_blocks_before_doctor_or_target_write(self) -> None:
        installer = _load_installer()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            hermes_home = root / "hermes"
            hermes_home.mkdir()
            commands: list[list[str]] = []

            def runner(command, **kwargs):
                commands.append(command)
                raise AssertionError("doctor must not run while profile installer lock is busy")

            class BusyLock:
                def __init__(self, path):
                    self.path = path

                def __enter__(self):
                    raise installer.ProfileLockError("busy")

                def __exit__(self, exc_type, exc, traceback):
                    return False

            with mock.patch.object(installer, "_ProfileLock", BusyLock, create=True):
                code, result = installer.install_team_skill(
                    source_root=ROOT,
                    hermes_home=hermes_home,
                    registry=root / "registry.sqlite",
                    state_dir=root / "state",
                    receipt_dir=root / "receipts",
                    runner=runner,
                )

            self.assertEqual(code, 2)
            self.assertEqual(result["code"], "INSTALL_BUSY")
            self.assertEqual(commands, [])
            self.assertFalse((hermes_home / "skills").exists())

    def test_doctor_evidence_must_bind_to_requested_paths(self) -> None:
        installer = _load_installer()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            hermes_home = root / "hermes"
            hermes_home.mkdir()
            requested_registry = root / "registry.sqlite"
            requested_state = root / "state"
            requested_receipts = root / "receipts"
            checks = _path_bound_doctor_checks(
                root / "wrong.sqlite", requested_state, requested_receipts
            )

            def wrong_path_report(command, **kwargs):
                return subprocess.CompletedProcess(
                    command,
                    0,
                    stdout=json.dumps(
                        {
                            "schema_version": 1,
                            "ok": True,
                            "read_only": True,
                            "summary": {"pass": 9, "warn": 0, "block": 0, "total": 9},
                            "checks": checks,
                        }
                    ),
                    stderr="",
                )

            code, result = installer.install_team_skill(
                source_root=ROOT,
                hermes_home=hermes_home,
                registry=requested_registry,
                state_dir=requested_state,
                receipt_dir=requested_receipts,
                runner=wrong_path_report,
            )

            self.assertEqual(code, 2)
            self.assertEqual(result["code"], "DOCTOR_INVALID")
            self.assertFalse((hermes_home / "skills").exists())

    def test_doctor_timeout_is_bounded_and_does_not_write(self) -> None:
        installer = _load_installer()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            hermes_home = root / "hermes"
            hermes_home.mkdir()

            def timed_out(command, **kwargs):
                self.assertEqual(kwargs["timeout"], 30)
                raise subprocess.TimeoutExpired(command, kwargs["timeout"])

            try:
                code, result = installer.install_team_skill(
                    source_root=ROOT,
                    hermes_home=hermes_home,
                    registry=root / "registry.sqlite",
                    state_dir=root / "state",
                    receipt_dir=root / "receipts",
                    runner=timed_out,
                )
            except (KeyError, subprocess.TimeoutExpired) as error:
                self.fail(f"doctor timeout escaped bounded fail-closed handling: {error}")

            self.assertEqual(code, 2)
            self.assertEqual(result["code"], "DOCTOR_UNAVAILABLE")
            self.assertFalse((hermes_home / "skills").exists())

    def test_backup_cleanup_failure_is_not_reported_as_full_success(self) -> None:
        installer = _load_installer()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            hermes_home = root / "hermes"
            target = hermes_home / "skills" / "obveri"
            target.mkdir(parents=True)
            (target / "SKILL.md").write_text("reviewed-old-team-skill\n", encoding="utf-8")

            def ready_and_discovered(command, **kwargs):
                if command[0] == "obveri":
                    return subprocess.CompletedProcess(
                        command,
                        0,
                        stdout=json.dumps(
                            {
                                "schema_version": 1,
                                "ok": True,
                                "read_only": True,
                                "summary": {"pass": 9, "warn": 0, "block": 0, "total": 9},
                                "checks": _path_bound_doctor_checks(Path(directory).resolve() / "registry.sqlite", Path(directory).resolve() / "state", Path(directory).resolve() / "receipts"),
                            }
                        ),
                        stderr="",
                    )
                return subprocess.CompletedProcess(command, 0, stdout="│ obveri │ │ local │ local │ enabled │\n", stderr="")

            real_rmtree = installer.shutil.rmtree

            def controlled_rmtree(path, *args, **kwargs):
                if Path(path).name.startswith(".obveri.backup-"):
                    raise OSError("simulated backup cleanup failure")
                return real_rmtree(path, *args, **kwargs)

            with mock.patch.object(installer.shutil, "rmtree", side_effect=controlled_rmtree):
                code, result = installer.install_team_skill(
                    source_root=ROOT,
                    hermes_home=hermes_home,
                    registry=root / "registry.sqlite",
                    state_dir=root / "state",
                    receipt_dir=root / "receipts",
                    replace=True,
                    runner=ready_and_discovered,
                )

            self.assertEqual(code, 2)
            self.assertFalse(result["ready"])
            self.assertEqual(result["code"], "BACKUP_CLEANUP_FAILED")
            self.assertEqual(
                (target / "SKILL.md").read_bytes(),
                (ROOT / "skills" / "obveri" / "SKILL.md").read_bytes(),
            )
            self.assertEqual(len(list((hermes_home / "skills").glob(".obveri.backup-*"))), 1)

    def test_restore_failure_returns_stable_code_and_preserves_backup(self) -> None:
        installer = _load_installer()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            hermes_home = root / "hermes"
            target = hermes_home / "skills" / "obveri"
            target.mkdir(parents=True)
            (target / "SKILL.md").write_text("reviewed-old-team-skill\n", encoding="utf-8")
            restoring = False

            def ready_then_missing(command, **kwargs):
                nonlocal restoring
                if command[0] == "obveri":
                    return subprocess.CompletedProcess(
                        command,
                        0,
                        stdout=json.dumps(
                            {
                                "schema_version": 1,
                                "ok": True,
                                "read_only": True,
                                "summary": {"pass": 9, "warn": 0, "block": 0, "total": 9},
                                "checks": _path_bound_doctor_checks(Path(directory).resolve() / "registry.sqlite", Path(directory).resolve() / "state", Path(directory).resolve() / "receipts"),
                            }
                        ),
                        stderr="",
                    )
                restoring = True
                return subprocess.CompletedProcess(command, 0, stdout="no team skills\n", stderr="")

            real_replace = Path.replace

            def controlled_replace(path, destination):
                if restoring and path.name.startswith(".obveri.backup-"):
                    raise OSError("simulated restore failure")
                return real_replace(path, destination)

            with mock.patch.object(Path, "replace", new=controlled_replace):
                try:
                    code, result = installer.install_team_skill(
                        source_root=ROOT,
                        hermes_home=hermes_home,
                        registry=root / "registry.sqlite",
                        state_dir=root / "state",
                        receipt_dir=root / "receipts",
                        replace=True,
                        runner=ready_then_missing,
                    )
                except OSError as error:
                    self.fail(f"rollback error escaped instead of returning JSON-safe evidence: {error}")

            self.assertEqual(code, 2)
            self.assertEqual(result["code"], "ROLLBACK_FAILED")
            backups = list((hermes_home / "skills").glob(".obveri.backup-*"))
            self.assertEqual(len(backups), 1)
            self.assertEqual(
                (backups[0] / "SKILL.md").read_text(encoding="utf-8"),
                "reviewed-old-team-skill\n",
            )

    def test_doctor_summary_without_matching_check_evidence_is_rejected(self) -> None:
        installer = _load_installer()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            hermes_home = root / "hermes"
            hermes_home.mkdir()

            def summary_only(command, **kwargs):
                return subprocess.CompletedProcess(
                    command,
                    0,
                    stdout=json.dumps(
                        {
                            "schema_version": 1,
                            "ok": True,
                            "read_only": True,
                            "summary": {"pass": 9, "warn": 0, "block": 0, "total": 9},
                            "checks": [],
                        }
                    ),
                    stderr="",
                )

            code, result = installer.install_team_skill(
                source_root=ROOT,
                hermes_home=hermes_home,
                registry=root / "registry.sqlite",
                state_dir=root / "state",
                receipt_dir=root / "receipts",
                runner=summary_only,
            )

            self.assertEqual(code, 2)
            self.assertEqual(result["code"], "DOCTOR_INVALID")
            self.assertFalse((hermes_home / "skills").exists())

    def test_redirected_hermes_home_is_rejected_before_any_command(self) -> None:
        installer = _load_installer()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            hermes_home = root / "redirected-home"
            hermes_home.mkdir()
            calls: list[list[str]] = []

            def recording_runner(command, **kwargs):
                calls.append(command)
                return subprocess.CompletedProcess(command, 0, stdout="{}", stderr="")

            real_detector = installer._is_redirect
            with mock.patch.object(
                installer,
                "_is_redirect",
                side_effect=lambda path: path == hermes_home or real_detector(path),
            ):
                code, result = installer.install_team_skill(
                    source_root=ROOT,
                    hermes_home=hermes_home,
                    registry=root / "registry.sqlite",
                    state_dir=root / "state",
                    receipt_dir=root / "receipts",
                    runner=recording_runner,
                )

            self.assertEqual(code, 2)
            self.assertEqual(result["code"], "INVALID_PATH")
            self.assertEqual(calls, [])
            self.assertFalse((hermes_home / "skills").exists())

    def test_matching_skill_file_with_extra_target_file_is_not_unchanged(self) -> None:
        installer = _load_installer()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            hermes_home = root / "hermes"
            target = hermes_home / "skills" / "obveri"
            target.mkdir(parents=True)
            (target / "SKILL.md").write_bytes((ROOT / "skills" / "obveri" / "SKILL.md").read_bytes())
            (target / "unreviewed.txt").write_text("unexpected\n", encoding="utf-8")

            def doctor_only(command, **kwargs):
                return subprocess.CompletedProcess(
                    command,
                    0,
                    stdout=json.dumps(
                        {
                            "schema_version": 1,
                            "ok": True,
                            "read_only": True,
                            "summary": {"pass": 9, "warn": 0, "block": 0, "total": 9},
                            "checks": _path_bound_doctor_checks(Path(directory).resolve() / "registry.sqlite", Path(directory).resolve() / "state", Path(directory).resolve() / "receipts"),
                        }
                    ),
                    stderr="",
                )

            code, result = installer.install_team_skill(
                source_root=ROOT,
                hermes_home=hermes_home,
                registry=root / "registry.sqlite",
                state_dir=root / "state",
                receipt_dir=root / "receipts",
                runner=doctor_only,
            )

            self.assertEqual(code, 2)
            self.assertEqual(result["code"], "TARGET_EXISTS")
            self.assertTrue((target / "unreviewed.txt").is_file())

    def test_inconsistent_doctor_summary_is_rejected_without_writing(self) -> None:
        installer = _load_installer()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            hermes_home = root / "hermes"
            hermes_home.mkdir()

            def inconsistent_doctor(command, **kwargs):
                return subprocess.CompletedProcess(
                    command,
                    0,
                    stdout=json.dumps(
                        {
                            "schema_version": 1,
                            "ok": True,
                            "read_only": True,
                            "summary": {"pass": 9, "warn": 0, "block": 0, "total": 8},
                            "checks": _path_bound_doctor_checks(Path(directory).resolve() / "registry.sqlite", Path(directory).resolve() / "state", Path(directory).resolve() / "receipts"),
                        }
                    ),
                    stderr="",
                )

            code, result = installer.install_team_skill(
                source_root=ROOT,
                hermes_home=hermes_home,
                registry=root / "registry.sqlite",
                state_dir=root / "state",
                receipt_dir=root / "receipts",
                runner=inconsistent_doctor,
            )

            self.assertEqual(code, 2)
            self.assertEqual(result["code"], "DOCTOR_INVALID")
            self.assertFalse((hermes_home / "skills").exists())

    def test_cli_maps_explicit_paths_and_emits_single_json_result(self) -> None:
        installer = _load_installer()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            hermes_home = root / "hermes"
            hermes_home.mkdir()
            expected = {"ready": True, "code": "TEAM_SKILL_READY", "skills": []}
            output = io.StringIO()
            with mock.patch.object(installer, "install_team_skill", return_value=(0, expected)) as call:
                with redirect_stdout(output):
                    code = installer.main(
                        [
                            "--source-root", str(ROOT),
                            "--hermes-home", str(hermes_home),
                            "--registry", str(root / "registry.sqlite"),
                            "--state-dir", str(root / "state"),
                            "--receipt-dir", str(root / "receipts"),
                            "--skill", "obveri",
                            "--replace",
                            "--doctor-executable", "reviewed-obveri",
                            "--hermes-executable", "reviewed-hermes",
                        ]
                    )

            self.assertEqual(code, 0)
            self.assertEqual(json.loads(output.getvalue()), expected)
            call.assert_called_once_with(
                source_root=ROOT,
                hermes_home=hermes_home,
                registry=root / "registry.sqlite",
                state_dir=root / "state",
                receipt_dir=root / "receipts",
                skill_names=("obveri",),
                replace=True,
                doctor_command=("reviewed-obveri",),
                hermes_command=("reviewed-hermes",),
            )

    def test_relative_hermes_home_is_rejected_before_any_command(self) -> None:
        installer = _load_installer()
        calls: list[list[str]] = []

        def recording_runner(command, **kwargs):
            calls.append(command)
            return subprocess.CompletedProcess(command, 0, stdout="{}", stderr="")

        code, result = installer.install_team_skill(
            source_root=ROOT,
            hermes_home=Path("relative-profile"),
            registry=ROOT / ".tmp-registry.sqlite",
            state_dir=ROOT / ".tmp-state",
            receipt_dir=ROOT / ".tmp-receipts",
            runner=recording_runner,
        )

        self.assertEqual(code, 2)
        self.assertEqual(result["code"], "INVALID_PATH")
        self.assertEqual(calls, [])

    def test_replace_rolls_back_existing_skill_when_hermes_discovery_fails(self) -> None:
        installer = _load_installer()
        with tempfile.TemporaryDirectory() as directory:
            hermes_home = Path(directory).resolve() / "hermes"
            skill_root = hermes_home / "skills" / "obveri"
            skill_root.mkdir(parents=True)
            old_bytes = b"reviewed-old-team-skill\n"
            (skill_root / "SKILL.md").write_bytes(old_bytes)

            def ready_then_missing(command, **kwargs):
                if command[0] == "obveri":
                    return subprocess.CompletedProcess(
                        command,
                        0,
                        stdout=json.dumps(
                            {
                                "schema_version": 1,
                                "ok": True,
                                "read_only": True,
                                "summary": {"pass": 9, "warn": 0, "block": 0, "total": 9},
                                "checks": _path_bound_doctor_checks(Path(directory).resolve() / "registry.sqlite", Path(directory).resolve() / "state", Path(directory).resolve() / "receipts"),
                            }
                        ),
                        stderr="",
                    )
                return subprocess.CompletedProcess(command, 0, stdout="no team skills\n", stderr="")

            code, result = installer.install_team_skill(
                source_root=ROOT,
                hermes_home=hermes_home,
                registry=Path(directory).resolve() / "registry.sqlite",
                state_dir=Path(directory).resolve() / "state",
                receipt_dir=Path(directory).resolve() / "receipts",
                replace=True,
                runner=ready_then_missing,
            )

            self.assertEqual(code, 2)
            self.assertEqual(result["code"], "HERMES_DISCOVERY_FAILED")
            self.assertEqual((skill_root / "SKILL.md").read_bytes(), old_bytes)
            leftovers = [path.name for path in (hermes_home / "skills").iterdir() if path.name.startswith(".")]
            self.assertEqual(leftovers, [])

    def test_existing_different_skill_requires_explicit_replace(self) -> None:
        installer = _load_installer()
        with tempfile.TemporaryDirectory() as directory:
            hermes_home = Path(directory).resolve() / "hermes"
            target = hermes_home / "skills" / "obveri" / "SKILL.md"
            target.parent.mkdir(parents=True)
            target.write_text("existing-team-skill\n", encoding="utf-8")

            def doctor_only(command, **kwargs):
                self.assertEqual(command[0], "obveri")
                return subprocess.CompletedProcess(
                    command,
                    0,
                    stdout=json.dumps(
                        {
                            "schema_version": 1,
                            "ok": True,
                            "read_only": True,
                            "summary": {"pass": 9, "warn": 0, "block": 0, "total": 9},
                            "checks": _path_bound_doctor_checks(Path(directory).resolve() / "registry.sqlite", Path(directory).resolve() / "state", Path(directory).resolve() / "receipts"),
                        }
                    ),
                    stderr="",
                )

            code, result = installer.install_team_skill(
                source_root=ROOT,
                hermes_home=hermes_home,
                registry=Path(directory).resolve() / "registry.sqlite",
                state_dir=Path(directory).resolve() / "state",
                receipt_dir=Path(directory).resolve() / "receipts",
                runner=doctor_only,
            )

            self.assertEqual(code, 2)
            self.assertEqual(result["code"], "TARGET_EXISTS")
            self.assertEqual(target.read_text(encoding="utf-8"), "existing-team-skill\n")

    def test_ready_doctor_installs_exact_canonical_skill_and_verifies_discovery(self) -> None:
        installer = _load_installer()
        with tempfile.TemporaryDirectory() as directory:
            hermes_home = Path(directory).resolve() / "hermes"
            hermes_home.mkdir()

            def ready_commands(command, **kwargs):
                if command[0] == "obveri":
                    return subprocess.CompletedProcess(
                        command,
                        0,
                        stdout=json.dumps(
                            {
                                "schema_version": 1,
                                "ok": True,
                                "read_only": True,
                                "summary": {"pass": 9, "warn": 0, "block": 0, "total": 9},
                                "checks": _path_bound_doctor_checks(Path(directory).resolve() / "registry.sqlite", Path(directory).resolve() / "state", Path(directory).resolve() / "receipts"),
                            }
                        ),
                        stderr="",
                    )
                if command[:3] == ["hermes", "skills", "list"]:
                    self.assertEqual(kwargs["env"]["HERMES_HOME"], str(hermes_home))
                    return subprocess.CompletedProcess(command, 0, stdout="│ obveri │ │ local │ local │ enabled │\n", stderr="")
                self.fail(f"unexpected command: {command}")

            code, result = installer.install_team_skill(
                source_root=ROOT,
                hermes_home=hermes_home,
                registry=Path(directory).resolve() / "registry.sqlite",
                state_dir=Path(directory).resolve() / "state",
                receipt_dir=Path(directory).resolve() / "receipts",
                runner=ready_commands,
            )

            target = hermes_home / "skills" / "obveri" / "SKILL.md"
            self.assertEqual(code, 0)
            self.assertTrue(result["ready"])
            self.assertIn("skills", result, "installer did not return installed skill evidence")
            self.assertEqual(result["skills"], [{
                "name": "obveri",
                "version": "1.3.0",
                "status": "installed",
                "sha256": result["skills"][0]["sha256"],
            }])
            self.assertRegex(result["skills"][0]["sha256"], r"^[0-9a-f]{64}$")
            self.assertEqual(
                target.read_bytes(),
                (ROOT / "skills" / "obveri" / "SKILL.md").read_bytes(),
            )

    def test_blocked_doctor_does_not_create_skill_target(self) -> None:
        self.assertTrue(SCRIPT.is_file(), "team skill installer is missing")
        installer = _load_installer()
        with tempfile.TemporaryDirectory() as directory:
            hermes_home = Path(directory).resolve() / "hermes"
            hermes_home.mkdir()

            def blocked_doctor(command, **kwargs):
                return subprocess.CompletedProcess(
                    command,
                    2,
                    stdout=json.dumps(
                        {
                            "schema_version": 1,
                            "ok": False,
                            "read_only": True,
                            "summary": {"pass": 8, "warn": 0, "block": 1, "total": 9},
                            "checks": _path_bound_doctor_checks(
                                Path(directory).resolve() / "registry.sqlite",
                                Path(directory).resolve() / "state",
                                Path(directory).resolve() / "receipts",
                                blocked=True,
                            ),
                        }
                    ),
                    stderr="",
                )

            code, result = installer.install_team_skill(
                source_root=ROOT,
                hermes_home=hermes_home,
                registry=Path(directory).resolve() / "registry.sqlite",
                state_dir=Path(directory).resolve() / "state",
                receipt_dir=Path(directory).resolve() / "receipts",
                runner=blocked_doctor,
            )

            self.assertEqual(code, 2)
            self.assertEqual(result["code"], "DOCTOR_BLOCKED")
            self.assertFalse((hermes_home / "skills" / "obveri").exists())


if __name__ == "__main__":
    unittest.main()
