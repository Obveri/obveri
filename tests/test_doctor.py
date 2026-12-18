from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from obveri import __version__
from obveri.cli import main
from obveri.doctor import _probe_launcher, collect_doctor_report


class DoctorCliTests(unittest.TestCase):
    def test_doctor_runs_without_opening_or_creating_storage(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            registry = root / "missing" / "resources.sqlite"
            state_directory = root / "missing" / "state"
            receipt_directory = root / "missing" / "receipts"
            stdout = io.StringIO()
            stderr = io.StringIO()

            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(
                stderr
            ), patch(
                "obveri.cli.Registry.open",
                side_effect=AssertionError("doctor must not open registry storage"),
            ):
                code = main(
                    [
                        "doctor",
                        "--registry",
                        str(registry),
                        "--state-dir",
                        str(state_directory),
                        "--receipt-dir",
                        str(receipt_directory),
                    ]
                )

            self.assertIn(code, (0, 2), stderr.getvalue())
            self.assertEqual(stderr.getvalue(), "")
            report = json.loads(stdout.getvalue())
            self.assertEqual(report["schema_version"], 1)
            self.assertIs(report["ok"], code == 0)
            self.assertEqual(
                report["summary"]["total"],
                report["summary"]["pass"]
                + report["summary"]["warn"]
                + report["summary"]["block"],
            )
            self.assertFalse(registry.exists())
            self.assertFalse(state_directory.exists())
            self.assertFalse(receipt_directory.exists())

    def test_broken_launcher_blocks_without_exposing_process_output(self) -> None:
        probe_results = {
            "obveri": {
                "status": "PASS",
                "code": "LAUNCHER_OK",
                "detail": "launcher responded successfully",
                "path": "C:/tools/obveri.exe",
            },
            "obveri-broker": {
                "status": "BLOCK",
                "code": "BROKEN_ENTRY_POINT",
                "detail": "launcher cannot import its package",
                "path": "C:/tools/obveri-broker.exe",
            },
        }

        report = collect_doctor_report(
            launcher_probe=lambda name, _argument: probe_results[name]
        )

        self.assertFalse(report["ok"])
        self.assertEqual(report["summary"]["block"], 1)
        broken = next(
            check
            for check in report["checks"]
            if check["name"] == "launcher:obveri-broker"
        )
        self.assertEqual(broken["status"], "BLOCK")
        self.assertEqual(broken["evidence"]["code"], "BROKEN_ENTRY_POINT")
        self.assertNotIn("stderr", json.dumps(report).casefold())

    def test_launcher_success_requires_expected_command_identity(self) -> None:
        with patch(
            "obveri.doctor.shutil.which", return_value="C:/tools/obveri.exe"
        ), patch("obveri.doctor.subprocess.run") as run:
            run.return_value.returncode = 0
            run.return_value.stdout = "different-tool 9.9\n"
            run.return_value.stderr = ""

            result = _probe_launcher("obveri", "--version")

        self.assertEqual(result["status"], "BLOCK")
        self.assertEqual(result["code"], "LAUNCHER_IDENTITY_MISMATCH")

    def test_launcher_rejects_stale_version_identity(self) -> None:
        with patch(
            "obveri.doctor.shutil.which", return_value="C:/tools/obveri.exe"
        ), patch("obveri.doctor.subprocess.run") as run:
            run.return_value.returncode = 0
            run.return_value.stdout = "obveri 0.1.0\n"
            run.return_value.stderr = ""

            result = _probe_launcher("obveri", "--version")

        self.assertEqual(result["status"], "BLOCK")
        self.assertEqual(result["code"], "LAUNCHER_IDENTITY_MISMATCH")

    def test_launcher_rejects_embedded_version_identity(self) -> None:
        with patch(
            "obveri.doctor.shutil.which", return_value="C:/tools/obveri.exe"
        ), patch("obveri.doctor.subprocess.run") as run:
            run.return_value.returncode = 0
            run.return_value.stdout = f"evil-tool notice: obveri {__version__}\n"
            run.return_value.stderr = ""

            result = _probe_launcher("obveri", "--version")

        self.assertEqual(result["status"], "BLOCK")
        self.assertEqual(result["code"], "LAUNCHER_IDENTITY_MISMATCH")

    def test_broker_launcher_rejects_prefixed_command_identity(self) -> None:
        with patch(
            "obveri.doctor.shutil.which",
            return_value="C:/tools/obveri-broker.exe",
        ), patch("obveri.doctor.subprocess.run") as run:
            run.return_value.returncode = 0
            run.return_value.stdout = "usage: obveri-broker-shadow [-h]\n"
            run.return_value.stderr = ""

            result = _probe_launcher("obveri-broker", "--help")

        self.assertEqual(result["status"], "BLOCK")
        self.assertEqual(result["code"], "LAUNCHER_IDENTITY_MISMATCH")

    def test_launcher_import_failure_is_classified_without_raw_stderr(self) -> None:
        with patch(
            "obveri.doctor.shutil.which", return_value="C:/tools/obveri.exe"
        ), patch("obveri.doctor.subprocess.run") as run:
            run.return_value.returncode = 1
            run.return_value.stdout = ""
            run.return_value.stderr = (
                "ModuleNotFoundError: No module named 'obveri'; token=do-not-leak"
            )

            result = _probe_launcher("obveri", "--version")

        self.assertEqual(result["status"], "BLOCK")
        self.assertEqual(result["code"], "BROKEN_ENTRY_POINT")
        self.assertNotIn("do-not-leak", json.dumps(result))

    def test_network_storage_is_blocked_before_filesystem_access(self) -> None:
        passing_probe = lambda _name, _argument: {
            "status": "PASS",
            "code": "LAUNCHER_OK",
            "detail": "launcher responded successfully",
            "path": "C:/tools/launcher.exe",
        }

        report = collect_doctor_report(
            registry_path="//untrusted-server/share/resources.sqlite",
            launcher_probe=passing_probe,
        )

        self.assertFalse(report["ok"])
        path_check = next(
            check for check in report["checks"] if check["name"] == "registry_path"
        )
        self.assertEqual(path_check["status"], "BLOCK")
        self.assertIn("local filesystem", path_check["detail"])

    def test_stateful_commands_still_require_registry(self) -> None:
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            code = main(["list"])

        self.assertEqual(code, 1)
        error = json.loads(stderr.getvalue())
        self.assertEqual(error["code"], "USAGE_ERROR")
        self.assertIn("--registry", error["error"])

    def test_posix_path_check_warns_when_mount_locality_cannot_be_attested(self) -> None:
        passing_probe = lambda _name, _argument: {
            "status": "PASS",
            "code": "LAUNCHER_OK",
            "detail": "launcher responded successfully",
            "path": "/usr/local/bin/launcher",
        }

        report = collect_doctor_report(
            registry_path="/tmp/obveri/resources.sqlite",
            launcher_probe=passing_probe,
            platform_name="linux",
        )

        self.assertTrue(report["ok"])
        path_check = next(
            check for check in report["checks"] if check["name"] == "registry_path"
        )
        self.assertEqual(path_check["status"], "WARN")
        self.assertIn("cannot attest mount locality", path_check["detail"])


if __name__ == "__main__":
    unittest.main()
