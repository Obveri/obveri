import importlib
import importlib.util
import sys
import unittest
from importlib.metadata import version
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

obveri = importlib.import_module("obveri")
RETIRED = "".join(("veri", "pact"))


class VersionIdentityTests(unittest.TestCase):
    def test_canonical_module_and_distribution_versions_match_alpha_identity(self):
        self.assertEqual(obveri.__version__, "0.2.0a2")
        self.assertEqual(obveri.__version__, version("obveri"))

    def test_retired_module_is_not_importable(self):
        self.assertIsNone(importlib.util.find_spec(RETIRED))
        with self.assertRaises(ModuleNotFoundError):
            importlib.import_module(RETIRED)


if __name__ == "__main__":
    unittest.main()
