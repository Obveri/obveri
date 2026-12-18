from __future__ import annotations

from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]


class AgentSkillTests(unittest.TestCase):
    def test_canonical_skill_is_the_only_obveri_product_skill(self) -> None:
        skill_root = ROOT / "skills"
        self.assertTrue((skill_root / "obveri" / "SKILL.md").is_file())
        product_skills = [path.name for path in skill_root.iterdir() if path.is_dir()]
        self.assertEqual(["obveri"], sorted(product_skills))

    def test_skill_documents_fail_closed_workflow(self) -> None:
        text = (ROOT / "skills" / "obveri" / "SKILL.md").read_text(encoding="utf-8")
        for required in ("obveri", "obveri-broker", "fail closed", "doctor"):
            self.assertIn(required, text.lower())


if __name__ == "__main__":
    unittest.main()
