from __future__ import annotations

import re
import tomllib
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class PublicSourceReadinessTests(unittest.TestCase):
    def test_security_policy_uses_private_reporting_and_matches_package_version(self) -> None:
        policy_path = ROOT / "SECURITY.md"
        self.assertTrue(policy_path.is_file(), "SECURITY.md is required before public source")
        policy = policy_path.read_text(encoding="utf-8")
        project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        version = project["project"]["version"]

        self.assertIn(
            "https://github.com/obveri/obveri/security/advisories/new",
            policy,
        )
        self.assertRegex(policy, re.compile(r"do not .*public issue", re.IGNORECASE))
        self.assertIn(f"`{version}`", policy)
        self.assertRegex(policy, re.compile(r"no production (credentials|secrets)", re.IGNORECASE))

    def test_contribution_contract_is_reproducible_and_safety_bounded(self) -> None:
        guide_path = ROOT / "CONTRIBUTING.md"
        self.assertTrue(guide_path.is_file(), "CONTRIBUTING.md is required before public source")
        guide = guide_path.read_text(encoding="utf-8")

        self.assertIn("uv sync --locked --python 3.11", guide)
        self.assertIn("python -m unittest discover -s tests -v", guide)
        self.assertRegex(guide, re.compile(r"test.*first", re.IGNORECASE | re.DOTALL))
        self.assertRegex(guide, re.compile(r"do not.*(secret|credential|token)", re.IGNORECASE))
        self.assertIn("candidate digest", guide.lower())
        self.assertIn("pull request", guide.lower())

    def test_public_operations_contracts_and_templates_are_present(self) -> None:
        required = {
            "GOVERNANCE.md": ("peawpongston-hub", "decision", "release"),
            "SUPPORT.md": ("best-effort", "no guaranteed", "SECURITY.md"),
            "docs/PRIVACY_AND_DATA_HANDLING.md": ("no telemetry", "retention", "deletion", "redact"),
            ".github/PULL_REQUEST_TEMPLATE.md": ("candidate digest", "security", "rollback"),
            ".github/ISSUE_TEMPLATE/bug_report.yml": ("private", "reproduction", "version"),
            ".github/ISSUE_TEMPLATE/feature_request.yml": ("outcome", "non-goals", "security"),
            ".github/ISSUE_TEMPLATE/config.yml": ("blank_issues_enabled: false", "security/advisories/new"),
        }
        for relative_path, markers in required.items():
            path = ROOT / relative_path
            with self.subTest(path=relative_path):
                self.assertTrue(path.is_file(), f"{relative_path} is required before public source")
                text = path.read_text(encoding="utf-8").lower()
                for marker in markers:
                    self.assertIn(marker.lower(), text)

    def test_public_contracts_are_discoverable_and_shipped_in_source_distribution(self) -> None:
        public_files = (
            "CODE_OF_CONDUCT.md",
            "CONTRIBUTING.md",
            "GOVERNANCE.md",
            "SECURITY.md",
            "SUPPORT.md",
        )
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        manifest = (ROOT / "MANIFEST.in").read_text(encoding="utf-8")
        project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]

        for filename in public_files:
            with self.subTest(filename=filename):
                self.assertTrue((ROOT / filename).is_file())
                self.assertIn(f"]({filename})", readme)
                self.assertIn(f"include {filename}", manifest)

        self.assertIn("](docs/PRIVACY_AND_DATA_HANDLING.md)", readme)
        self.assertEqual(project["urls"]["Repository"], "https://github.com/obveri/obveri")
        self.assertEqual(
            project["urls"]["Security"],
            "https://github.com/obveri/obveri/security/policy",
        )

    def test_public_docs_and_sdist_are_ready_for_anonymous_users(self) -> None:
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        package_readme = (ROOT / "PACKAGE_README.md").read_text(encoding="utf-8")
        manifest = (ROOT / "MANIFEST.in").read_text(encoding="utf-8")

        for document in (readme, package_readme):
            self.assertNotRegex(document, re.compile(r"access-controlled|authorized source checkout", re.IGNORECASE))

        for url in (
            "https://github.com/obveri/obveri",
            "https://github.com/obveri/obveri/security/policy",
            "https://github.com/obveri/obveri/blob/main/SUPPORT.md",
            "https://github.com/obveri/obveri/blob/main/docs/PRIVACY_AND_DATA_HANDLING.md",
        ):
            self.assertIn(url, package_readme)

        self.assertIn("recursive-include assets *.svg *.jpg", manifest)
        self.assertIn("assets/brand/obveri-cover.jpg", readme)
        self.assertTrue((ROOT / "assets/brand/obveri-cover.jpg").is_file())
        self.assertTrue((ROOT / "assets/brand/obveri-logo.jpg").is_file())

    def test_planned_public_destination_is_not_claimed_live_before_authorization(self) -> None:
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        package_readme = (ROOT / "PACKAGE_README.md").read_text(encoding="utf-8")

        for document in (readme, package_readme):
            self.assertIn("planned public source destination", document.lower())
        self.assertNotIn("Clone the public source repository", readme)
        self.assertNotIn("the [public source repository]", package_readme)

    def test_initial_public_import_cannot_publish_private_recovery_history(self) -> None:
        process_path = ROOT / "docs/PUBLIC_RELEASE_PROCESS.md"
        self.assertTrue(process_path.is_file(), "public release process is required")
        process = process_path.read_text(encoding="utf-8").lower()
        for marker in (
            "verified clean export",
            "new repository",
            "must not push",
            "branches, tags, or refs",
            "noreply",
            "private recovery",
            "explicit release authorization",
        ):
            self.assertIn(marker, process)
        self.assertIn("](docs/PUBLIC_RELEASE_PROCESS.md)", (ROOT / "README.md").read_text(encoding="utf-8"))
        self.assertIn("include docs/PUBLIC_RELEASE_PROCESS.md", (ROOT / "MANIFEST.in").read_text(encoding="utf-8"))

    def test_release_rehearsal_is_manual_pinned_non_publishing_and_attested(self) -> None:
        workflow_path = ROOT / ".github/workflows/release-rehearsal.yml"
        verifier_path = ROOT / "scripts/verify_public_export.py"
        self.assertTrue(workflow_path.is_file())
        self.assertTrue(verifier_path.is_file())
        workflow = workflow_path.read_text(encoding="utf-8")
        ci_workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")

        self.assertIn("workflow_dispatch:", workflow)
        self.assertIn("verify_public_export.py", ci_workflow)
        self.assertIn("git archive", ci_workflow)
        self.assertNotRegex(workflow, re.compile(r"^\s+(push|pull_request):", re.MULTILINE))
        self.assertIn("contents: read", workflow)
        self.assertIn("id-token: write", workflow)
        self.assertIn("attestations: write", workflow)
        for pinned_action in (
            "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
            "actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0",
            "astral-sh/setup-uv@68559e99cc807c1eb7e9238fd43a15bba460eec2",
            "anchore/sbom-action@dfcb83b97731532d72be422cbc51ee64adb6fd56",
            "actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6",
            "actions/upload-artifact@b7c566a772e6b6bfb58ed0dc250532a479d7789f",
        ):
            self.assertIn(pinned_action, workflow)
        for marker in (
            "verify_public_export.py",
            "python -m unittest discover -s tests -v",
            "uv build",
            "SHA256SUMS",
            "sbom.spdx.json",
            "sbom-path:",
            "subject-path:",
        ):
            self.assertIn(marker, workflow)
        self.assertRegex(workflow, re.compile(r"wheel.*install|install.*wheel", re.IGNORECASE | re.DOTALL))
        self.assertRegex(workflow, re.compile(r"sdist.*install|install.*sdist", re.IGNORECASE | re.DOTALL))
        self.assertNotRegex(
            workflow,
            re.compile(r"twine\s+upload|pypa/gh-action-pypi-publish|gh\s+release\s+create", re.IGNORECASE),
        )


if __name__ == "__main__":
    unittest.main()
