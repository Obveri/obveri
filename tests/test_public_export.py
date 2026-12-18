from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "verify_public_export.py"


class PublicExportScannerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        spec = importlib.util.spec_from_file_location("verify_public_export", SCRIPT)
        if spec is None or spec.loader is None:
            raise AssertionError("scripts/verify_public_export.py must exist")
        cls.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.module)

    def test_safe_tree_has_no_violations(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "README.md").write_text("safe public example C:/Users/me/project\n", encoding="utf-8")
            self.assertEqual(self.module.scan_tree(root), [])

    def test_private_path_and_secret_patterns_are_rejected_without_echoing_secret(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            secret = "ghp_" + "A" * 36
            private_path = "C:/Users/" + "admin/private/project"
            (root / "evidence.txt").write_text(
                "workspace " + private_path + "\n" + secret + "\n",
                encoding="utf-8",
            )
            violations = self.module.scan_tree(root)
            rules = {item["rule"] for item in violations}
            rendered = repr(violations)
            self.assertIn("private-local-path", rules)
            self.assertIn("credential-pattern", rules)
            self.assertNotIn(secret, rendered)

    def test_private_key_sensitive_filename_and_symlink_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / ".env").write_text("SAFE=example\n", encoding="utf-8")
            key_header = "-----BEGIN " + "PRIVATE KEY-----"
            (root / "key.txt").write_text(
                key_header + "\nnot-a-real-key\n",
                encoding="utf-8",
            )
            target = root / "target.txt"
            target.write_text("safe\n", encoding="utf-8")
            link = root / "linked.txt"
            try:
                link.symlink_to(target)
            except OSError:
                self.skipTest("symlink creation is unavailable")
            rules = {item["rule"] for item in self.module.scan_tree(root)}
            self.assertIn("sensitive-filename", rules)
            self.assertIn("private-key-material", rules)
            self.assertIn("symlink", rules)


if __name__ == "__main__":
    unittest.main()
