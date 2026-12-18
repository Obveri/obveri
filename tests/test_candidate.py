from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from obveri.candidate import CandidateChangedError, candidate_digest, git_worktree_root


class CandidateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        subprocess.run(["git", "init", "-q"], cwd=self.root, check=True)
        subprocess.run(["git", "config", "user.email", "test@example.invalid"], cwd=self.root, check=True)
        subprocess.run(["git", "config", "user.name", "Test"], cwd=self.root, check=True)
        (self.root / "tracked.txt").write_text("tracked\n", encoding="utf-8")
        subprocess.run(["git", "add", "tracked.txt"], cwd=self.root, check=True)
        subprocess.run(["git", "commit", "-qm", "fixture"], cwd=self.root, check=True)

    def test_root_and_nested_invocations_have_identical_digest(self):
        nested = self.root / "a" / "b"
        nested.mkdir(parents=True)
        (self.root / "untracked.txt").write_text("untracked\n", encoding="utf-8")
        self.assertEqual(git_worktree_root(nested), self.root.resolve())
        self.assertEqual(candidate_digest(self.root), candidate_digest(nested))

    def test_tracked_deletion_and_untracked_content_change_digest(self):
        initial = candidate_digest(self.root)
        (self.root / "tracked.txt").unlink()
        deleted = candidate_digest(self.root)
        (self.root / "untracked.txt").write_text("new", encoding="utf-8")
        changed = candidate_digest(self.root)
        self.assertEqual(len({initial, deleted, changed}), 3)

    def test_non_git_context_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(CandidateChangedError):
                git_worktree_root(Path(directory))


if __name__ == "__main__":
    unittest.main()
