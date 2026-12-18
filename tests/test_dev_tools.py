from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from obveri.dev_tools import DevToolResolutionError, resolve_dev_command


class DevToolsResolutionTests(unittest.TestCase):
    def test_explicit_script_paths_are_never_rewritten(self) -> None:
        cases = [
            ["C:/tools/example.cmd", "arg1"],
            ["./dev.bat"],
            ["script.ps1"],
            ["/usr/local/bin/custom-tool", "--flag"],
            ["cmd.exe", "/c", "echo hi"],
        ]
        for argv in cases:
            with self.subTest(argv=argv):
                self.assertEqual(resolve_dev_command(argv, platform_name="win32"), argv)

    def test_windows_npm_and_npx_resolve_directly_to_node_exe_and_cli_js(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            node_exe = root / "node.exe"
            node_exe.write_bytes(b"MZ")
            npm_cli = root / "node_modules" / "npm" / "bin" / "npm-cli.js"
            npx_cli = root / "node_modules" / "npm" / "bin" / "npx-cli.js"
            npm_cli.parent.mkdir(parents=True, exist_ok=True)
            npm_cli.write_text("// npm\n", encoding="utf-8")
            npx_cli.write_text("// npx\n", encoding="utf-8")

            fake_which = lambda name: str(node_exe) if name in ("node.exe", "node") else None

            npm_argv = resolve_dev_command(
                ["npm", "run", "dev"], platform_name="win32", which=fake_which
            )
            self.assertEqual(
                npm_argv,
                [str(node_exe.resolve()), str(npm_cli.resolve()), "run", "dev"],
            )

            npx_argv = resolve_dev_command(
                ["npx", "vitest", "run"], platform_name="win32", which=fake_which
            )
            self.assertEqual(
                npx_argv,
                [str(node_exe.resolve()), str(npx_cli.resolve()), "vitest", "run"],
            )

    def test_windows_pnpm_prefers_direct_exe_or_falls_back_to_node_plus_pnpm_cjs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            node_exe = root / "node.exe"
            node_exe.write_bytes(b"MZ")
            pnpm_cjs = root / "node_modules" / "pnpm" / "bin" / "pnpm.cjs"
            pnpm_cjs.parent.mkdir(parents=True, exist_ok=True)
            pnpm_cjs.write_text("// pnpm\n", encoding="utf-8")

            fake_which_js = lambda name: str(node_exe) if name in ("node.exe", "node") else None
            self.assertEqual(
                resolve_dev_command(["pnpm", "dev"], platform_name="win32", which=fake_which_js),
                [str(node_exe.resolve()), str(pnpm_cjs.resolve()), "dev"],
            )

            pnpm_exe = root / "pnpm.exe"
            pnpm_exe.write_bytes(b"MZ")
            fake_which_exe = lambda name: str(pnpm_exe) if name == "pnpm.exe" else None
            self.assertEqual(
                resolve_dev_command(["pnpm", "dev"], platform_name="win32", which=fake_which_exe),
                [str(pnpm_exe.resolve()), "dev"],
            )

    def test_windows_uv_and_python_resolve_to_direct_exe_and_fail_closed_when_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            uv_exe = root / "uv.exe"
            uv_exe.write_bytes(b"MZ")
            resolved = resolve_dev_command(
                ["uv", "run", "pytest"],
                platform_name="win32",
                which=lambda name: str(uv_exe) if name == "uv.exe" else None,
            )
            self.assertEqual(resolved, [str(uv_exe.resolve()), "run", "pytest"])

            with self.assertRaises(DevToolResolutionError):
                resolve_dev_command(
                    ["uv", "run", "pytest"],
                    platform_name="win32",
                    which=lambda _name: None,
                )

    @unittest.skipIf(sys.platform == "win32", "POSIX executable permission bit test")
    def test_posix_resolves_allowlisted_tool_to_canonical_executable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tool = Path(tmp) / "uv"
            tool.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(tool, 0o755)
            resolved = resolve_dev_command(
                ["uv", "--version"],
                platform_name="linux",
                which=lambda name: str(tool) if name == "uv" else None,
            )
            self.assertEqual(resolved, [str(tool.resolve()), "--version"])


if __name__ == "__main__":
    unittest.main()
