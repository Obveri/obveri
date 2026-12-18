from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tomllib
import unittest


ROOT = Path(__file__).resolve().parents[1]
RETIRED = "".join(("veri", "pact"))


class BrandMigrationTests(unittest.TestCase):
    def test_only_canonical_entry_points_exist(self) -> None:
        project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertEqual(
            {
                "obveri": "obveri.cli:main",
                "obveri-broker": "obveri.broker_cli:main",
            },
            project["project"]["scripts"],
        )

    def test_retired_import_is_absent(self) -> None:
        self.assertIsNone(importlib.util.find_spec(RETIRED))
        environment = os.environ.copy()
        environment["PYTHONPATH"] = str(ROOT / "src")
        completed = subprocess.run(
            [sys.executable, "-m", RETIRED, "--version"],
            cwd=ROOT,
            env=environment,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(0, completed.returncode)

    def test_canonical_modules_are_directly_executable(self) -> None:
        environment = os.environ.copy()
        environment["PYTHONPATH"] = str(ROOT / "src")
        for module, argument, expected in (
            ("obveri.cli", "--version", "obveri 0.2.0a2"),
            ("obveri.broker_cli", "--help", "usage: obveri-broker"),
        ):
            with self.subTest(module=module):
                completed = subprocess.run(
                    [sys.executable, "-m", module, argument],
                    cwd=ROOT,
                    env=environment,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(0, completed.returncode, completed.stderr)
                self.assertIn(expected, completed.stdout)

    def test_protocol_and_broker_environment_are_canonical(self) -> None:
        from obveri.broker_actions import _safe_child_environment

        environment = _safe_child_environment()
        self.assertEqual("1", environment["OBVERI_BROKERED"])
        self.assertNotIn(RETIRED.upper() + "_BROKERED", environment)
        schema = (ROOT / "schemas" / "resource-lease.v1.schema.json").read_text(
            encoding="utf-8"
        )
        self.assertIn("https://obveri.dev/schemas/resource-lease.v1.schema.json", schema)

    def test_current_brand_assets_are_obveri_only(self) -> None:
        for asset in (
            "obveri-cover.jpg",
            "obveri-logo.jpg",
            "obveri-lockup.svg",
            "obveri-mark.svg",
            "obveri-mark-mono.svg",
            "obveri-mark-micro.svg",
        ):
            self.assertTrue((ROOT / "assets" / "brand" / asset).is_file())


if __name__ == "__main__":
    unittest.main()
