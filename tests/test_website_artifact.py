from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BUILD_ROOT = ROOT / "dist"
BUILD_SCRIPT = ROOT / "scripts" / "build_website.py"
SOURCE_PATHS = (
    "index.html",
    "website/th/index.html",
    "website/404.html",
    "website/_headers",
    "website/_redirects",
    "website/robots.txt",
    "website/sitemap.xml",
    "website/assets/site.css",
    "website/assets/site.js",
    "assets/brand/obveri-mark.svg",
    "assets/brand/obveri-cover.jpg",
)
FIXTURE_PATHS = (*SOURCE_PATHS, "scripts/build_website.py", ".gitattributes")
EXPECTED_ARTIFACT_FILES = {
    "404.html",
    "_headers",
    "_redirects",
    "assets/obveri-cover.jpg",
    "assets/obveri-mark.svg",
    "assets/site.css",
    "assets/site.js",
    "index.html",
    "th/index.html",
    "robots.txt",
    "sitemap.xml",
}


def _git(repository: Path, *arguments: str) -> str:
    result = subprocess.run(
        ["git", "-C", str(repository), *arguments],
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout.strip()


@contextmanager
def temporary_release_repository():
    BUILD_ROOT.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=BUILD_ROOT) as directory:
        repository = Path(directory) / "release-repository"
        repository.mkdir()
        _git(repository, "init", "--quiet")
        _git(repository, "config", "user.name", "Obveri Test")
        _git(repository, "config", "user.email", "obveri-test@example.invalid")
        _git(repository, "config", "core.autocrlf", "false")
        for relative in FIXTURE_PATHS:
            source = ROOT / relative
            target = repository / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target)
        _git(repository, "add", "--", *FIXTURE_PATHS)
        _git(repository, "commit", "--quiet", "-m", "website fixture")
        yield repository, _git(repository, "rev-parse", "HEAD")


def _artifact_path(repository: Path, commit: str) -> Path:
    return repository / "dist" / f"site-{commit}"


def _marker_path(repository: Path, commit: str) -> Path:
    return repository / "dist" / f".site-{commit}.complete"


def _command(repository: Path, commit: str = "HEAD") -> list[str]:
    return [
        sys.executable,
        str(repository / "scripts" / "build_website.py"),
        "--repository",
        str(repository),
        "--commit",
        commit,
    ]


def _build(repository: Path, commit: str = "HEAD") -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        _command(repository, commit),
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    )


def _artifact_files(output: Path) -> set[str]:
    return {path.relative_to(output).as_posix() for path in output.rglob("*") if path.is_file()}


class WebsiteArtifactContractTests(unittest.TestCase):
    def test_release_artifact_is_named_for_the_pinned_commit(self) -> None:
        with temporary_release_repository() as (repository, commit):
            result = _build(repository, commit)

            output = _artifact_path(repository, commit)
            self.assertTrue(output.is_dir())
            self.assertIn(str(output), result.stdout)
            self.assertIn(commit, result.stdout)
            self.assertTrue(_marker_path(repository, commit).is_file())

    def test_build_reads_pinned_commit_not_working_tree(self) -> None:
        with temporary_release_repository() as (repository, commit):
            committed_index = subprocess.run(
                ["git", "-C", str(repository), "cat-file", "blob", f"{commit}:index.html"],
                check=True,
                capture_output=True,
            ).stdout
            (repository / "index.html").write_text("uncommitted replacement", encoding="utf-8")

            _build(repository, commit)

            self.assertEqual(committed_index, (_artifact_path(repository, commit) / "index.html").read_bytes())

    def test_git_replace_refs_cannot_change_pinned_commit_bytes(self) -> None:
        with temporary_release_repository() as (repository, first_commit):
            first_index = subprocess.run(
                ["git", "-C", str(repository), "cat-file", "blob", f"{first_commit}:index.html"],
                check=True,
                capture_output=True,
            ).stdout
            index = repository / "index.html"
            index.write_bytes(index.read_bytes() + b"\n<!-- replacement commit -->\n")
            _git(repository, "add", "--", "index.html")
            _git(repository, "commit", "--quiet", "-m", "replacement website revision")
            replacement_commit = _git(repository, "rev-parse", "HEAD")
            _git(repository, "replace", first_commit, replacement_commit)

            _build(repository, first_commit)

            built_index = (_artifact_path(repository, first_commit) / "index.html").read_bytes()
            self.assertEqual(first_index, built_index)
            self.assertNotIn(b"replacement commit", built_index)

    def test_build_refuses_builder_code_that_drifted_from_pinned_commit(self) -> None:
        with temporary_release_repository() as (repository, commit):
            builder = repository / "scripts" / "build_website.py"
            builder.write_bytes(builder.read_bytes() + b"\n# unreviewed builder drift\n")

            result = subprocess.run(
                _command(repository, commit),
                cwd=ROOT,
                check=False,
                capture_output=True,
                text=True,
            )

            self.assertNotEqual(0, result.returncode)
            self.assertFalse(_artifact_path(repository, commit).exists())
            self.assertFalse(_marker_path(repository, commit).exists())

    def test_distinct_commits_publish_distinct_immutable_artifacts(self) -> None:
        with temporary_release_repository() as (repository, first_commit):
            _build(repository, first_commit)
            first_output = _artifact_path(repository, first_commit)
            first_index = (first_output / "index.html").read_bytes()

            index = repository / "index.html"
            index.write_bytes(index.read_bytes() + b"\n<!-- second commit -->\n")
            _git(repository, "add", "--", "index.html")
            _git(repository, "commit", "--quiet", "-m", "second website revision")
            second_commit = _git(repository, "rev-parse", "HEAD")
            _build(repository, second_commit)

            self.assertNotEqual(first_commit, second_commit)
            self.assertTrue(_artifact_path(repository, second_commit).is_dir())
            self.assertEqual(first_index, (first_output / "index.html").read_bytes())

    def test_build_produces_only_the_reviewed_static_site_allowlist(self) -> None:
        with temporary_release_repository() as (repository, commit):
            _build(repository, commit)
            output = _artifact_path(repository, commit)

            self.assertEqual(EXPECTED_ARTIFACT_FILES, _artifact_files(output))
            self.assertFalse(any(path.suffix in {".py", ".md", ".db"} for path in output.rglob("*")))
            self.assertFalse((output / ".git").exists())

    def test_missing_required_blob_fails_before_reserving_output(self) -> None:
        with temporary_release_repository() as (repository, _):
            _git(repository, "rm", "--quiet", "website/sitemap.xml")
            _git(repository, "commit", "--quiet", "-m", "remove required blob")
            commit = _git(repository, "rev-parse", "HEAD")

            result = subprocess.run(
                _command(repository, commit),
                cwd=ROOT,
                check=False,
                capture_output=True,
                text=True,
            )

            self.assertNotEqual(0, result.returncode)
            self.assertFalse(_artifact_path(repository, commit).exists())
            self.assertFalse(_marker_path(repository, commit).exists())

    def test_build_never_overwrites_unreviewed_destination(self) -> None:
        with temporary_release_repository() as (repository, commit):
            output = _artifact_path(repository, commit)
            output.parent.mkdir()
            output.mkdir()
            sentinel = output / "do-not-delete.txt"
            sentinel.write_text("unrelated", encoding="utf-8")

            result = subprocess.run(
                _command(repository, commit),
                cwd=ROOT,
                check=False,
                capture_output=True,
                text=True,
            )

            self.assertNotEqual(0, result.returncode)
            self.assertEqual("unrelated", sentinel.read_text(encoding="utf-8"))

    def test_build_never_overwrites_changed_completed_artifact(self) -> None:
        with temporary_release_repository() as (repository, commit):
            _build(repository, commit)
            generated_css = _artifact_path(repository, commit) / "assets" / "site.css"
            generated_css.write_text("owner changed this artifact", encoding="utf-8")

            result = subprocess.run(
                _command(repository, commit),
                cwd=ROOT,
                check=False,
                capture_output=True,
                text=True,
            )

            self.assertNotEqual(0, result.returncode)
            self.assertEqual("owner changed this artifact", generated_css.read_text(encoding="utf-8"))

    def test_incomplete_artifact_without_completion_marker_fails_closed(self) -> None:
        with temporary_release_repository() as (repository, commit):
            output = _artifact_path(repository, commit)
            output.parent.mkdir()
            output.mkdir()
            unrelated_index = output / "index.html"
            unrelated_index.write_text("unrelated site", encoding="utf-8")

            result = subprocess.run(
                _command(repository, commit),
                cwd=ROOT,
                check=False,
                capture_output=True,
                text=True,
            )

            self.assertNotEqual(0, result.returncode)
            self.assertEqual("unrelated site", unrelated_index.read_text(encoding="utf-8"))

    def test_stale_completion_marker_without_artifact_fails_closed(self) -> None:
        with temporary_release_repository() as (repository, commit):
            marker = _marker_path(repository, commit)
            marker.parent.mkdir()
            marker.write_text("unrelated marker", encoding="utf-8")

            result = subprocess.run(
                _command(repository, commit),
                cwd=ROOT,
                check=False,
                capture_output=True,
                text=True,
            )

            self.assertNotEqual(0, result.returncode)
            self.assertEqual("unrelated marker", marker.read_text(encoding="utf-8"))
            self.assertFalse(_artifact_path(repository, commit).exists())

    @unittest.skipUnless(sys.platform == "win32", "Windows junction regression")
    def test_build_refuses_junction_destination_before_writing_through_it(self) -> None:
        with temporary_release_repository() as (repository, commit):
            output = _artifact_path(repository, commit)
            output.parent.mkdir()
            target = repository / "junction-target"
            target.mkdir()
            junction = subprocess.run(
                ["cmd.exe", "/c", "mklink", "/J", str(output), str(target)],
                check=False,
                capture_output=True,
                text=True,
            )
            if junction.returncode != 0:
                self.skipTest(f"junction creation unavailable: {junction.stderr or junction.stdout}")

            result = subprocess.run(
                _command(repository, commit),
                cwd=ROOT,
                check=False,
                capture_output=True,
                text=True,
            )

            self.assertNotEqual(0, result.returncode)
            self.assertEqual([], list(target.iterdir()))

    @unittest.skipUnless(sys.platform == "win32", "Windows junction regression")
    def test_build_refuses_nested_assets_junction_without_touching_target(self) -> None:
        with temporary_release_repository() as (repository, commit):
            _build(repository, commit)
            output = _artifact_path(repository, commit)
            shutil.rmtree(output / "assets")
            target = repository / "junction-target"
            target.mkdir()
            unrelated_css = target / "site.css"
            unrelated_css.write_text("unrelated css", encoding="utf-8")
            junction = subprocess.run(
                ["cmd.exe", "/c", "mklink", "/J", str(output / "assets"), str(target)],
                check=False,
                capture_output=True,
                text=True,
            )
            if junction.returncode != 0:
                self.skipTest(f"junction creation unavailable: {junction.stderr or junction.stdout}")

            result = subprocess.run(
                _command(repository, commit),
                cwd=ROOT,
                check=False,
                capture_output=True,
                text=True,
            )

            self.assertNotEqual(0, result.returncode)
            self.assertEqual("unrelated css", unrelated_css.read_text(encoding="utf-8"))

    @unittest.skipUnless(sys.platform == "win32", "Windows junction regression")
    def test_build_refuses_junction_completion_marker(self) -> None:
        with temporary_release_repository() as (repository, commit):
            marker = _marker_path(repository, commit)
            marker.parent.mkdir()
            target = repository / "marker-target"
            target.mkdir()
            junction = subprocess.run(
                ["cmd.exe", "/c", "mklink", "/J", str(marker), str(target)],
                check=False,
                capture_output=True,
                text=True,
            )
            if junction.returncode != 0:
                self.skipTest(f"junction creation unavailable: {junction.stderr or junction.stdout}")

            result = subprocess.run(
                _command(repository, commit),
                cwd=ROOT,
                check=False,
                capture_output=True,
                text=True,
            )

            self.assertNotEqual(0, result.returncode)
            self.assertFalse(_artifact_path(repository, commit).exists())
            self.assertEqual([], list(target.iterdir()))

    def test_completed_artifact_cannot_be_reused_as_a_successful_build(self) -> None:
        with temporary_release_repository() as (repository, commit):
            _build(repository, commit)
            artifact = _artifact_path(repository, commit)
            marker = _marker_path(repository, commit)
            before = {
                path.relative_to(repository): path.read_bytes()
                for path in sorted(repository.rglob("*"))
                if path.is_file()
            }

            result = subprocess.run(
                _command(repository, commit),
                cwd=ROOT,
                check=False,
                capture_output=True,
                text=True,
            )

            self.assertNotEqual(0, result.returncode)
            self.assertTrue(artifact.is_dir())
            self.assertTrue(marker.is_file())
            after = {
                path.relative_to(repository): path.read_bytes()
                for path in sorted(repository.rglob("*"))
                if path.is_file()
            }
            self.assertEqual(before, after)

    def test_concurrent_builds_have_exactly_one_success(self) -> None:
        with temporary_release_repository() as (repository, commit):
            command = _command(repository, commit)
            first = subprocess.Popen(command, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            second = subprocess.Popen(command, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            first_stdout, first_stderr = first.communicate(timeout=30)
            second_stdout, second_stderr = second.communicate(timeout=30)

            results = ((first.returncode, first_stdout, first_stderr), (second.returncode, second_stdout, second_stderr))
            self.assertEqual(1, sum(returncode == 0 for returncode, _, _ in results), results)
            self.assertEqual(EXPECTED_ARTIFACT_FILES, _artifact_files(_artifact_path(repository, commit)))

    def test_built_index_has_production_metadata_and_no_inline_code(self) -> None:
        with temporary_release_repository() as (repository, commit):
            _build(repository, commit)
            html = (_artifact_path(repository, commit) / "index.html").read_text(encoding="utf-8")

            required = (
                '<link rel="canonical" href="https://obveri.com/">',
                '<meta property="og:url" content="https://obveri.com/">',
                '<meta property="og:image" content="https://obveri.com/assets/obveri-cover.jpg">',
                '<meta name="twitter:card" content="summary_large_image">',
                '<link rel="icon" href="/assets/obveri-mark.svg" type="image/svg+xml">',
                '<link rel="stylesheet" href="/assets/site.css">',
                '<script src="/assets/site.js" defer></script>',
                'href="https://github.com/obveri/obveri"',
                'href="https://github.com/obveri/obveri/security/policy"',
                'href="https://github.com/obveri/obveri/blob/main/docs/PRIVACY_AND_DATA_HANDLING.md"',
            )
            for marker in required:
                with self.subTest(marker=marker):
                    self.assertIn(marker, html)
            self.assertNotIn("<style", html.lower())
            self.assertNotIn("<script>", html.lower())
            self.assertNotIn("<form", html.lower())
            self.assertNotIn("fetch(", html.lower())

    def test_cloudflare_headers_fail_closed_for_network_and_embedding(self) -> None:
        with temporary_release_repository() as (repository, commit):
            _build(repository, commit)
            headers = (_artifact_path(repository, commit) / "_headers").read_text(encoding="utf-8")

            self.assertIn("default-src 'self'", headers)
            self.assertIn("connect-src 'none'", headers)
            self.assertIn("frame-ancestors 'none'", headers)
            self.assertIn("form-action 'none'", headers)
            self.assertIn("object-src 'none'", headers)
            self.assertNotIn("'unsafe-inline'", headers)
            self.assertIn("Strict-Transport-Security: max-age=31536000; includeSubDomains", headers)

    def test_discovery_and_error_assets_use_the_canonical_origin(self) -> None:
        with temporary_release_repository() as (repository, commit):
            _build(repository, commit)
            output = _artifact_path(repository, commit)
            robots = (output / "robots.txt").read_text(encoding="utf-8")
            sitemap = (output / "sitemap.xml").read_text(encoding="utf-8")
            not_found = (output / "404.html").read_text(encoding="utf-8")
            redirects = (output / "_redirects").read_text(encoding="utf-8")

            self.assertIn("Sitemap: https://obveri.com/sitemap.xml", robots)
            self.assertIn("<loc>https://obveri.com/</loc>", sitemap)
            self.assertIn("<loc>https://obveri.com/th/</loc>", sitemap)
            self.assertIn("Page not found", not_found)
            self.assertIn('href="/"', not_found)
            self.assertIn("/index.html / 301", redirects)
            for line in redirects.splitlines():
                if line.strip() and not line.lstrip().startswith("#"):
                    self.assertTrue(line.split()[0].startswith("/"), line)

    def test_operations_contract_documents_commit_addressed_release_gates(self) -> None:
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        runbook_path = ROOT / "docs" / "WEBSITE_OPERATIONS.md"
        self.assertTrue(runbook_path.is_file())
        runbook = runbook_path.read_text(encoding="utf-8")

        for text in (
            "python scripts/build_website.py --commit <approved-full-commit>",
            "dist/site-<full-commit>",
            "Cloudflare Pages",
            "explicit release-owner approval",
            "Rollback",
            "Content-Security-Policy",
            "automatic production deployment remains disabled",
        ):
            with self.subTest(text=text):
                self.assertIn(text, runbook)
        self.assertNotIn("allowlisted `dist/site` artifact", readme)
        self.assertIn("docs/WEBSITE_OPERATIONS.md", readme)
        self.assertIn("commit-addressed", readme)


if __name__ == "__main__":
    unittest.main()
