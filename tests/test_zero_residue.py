from __future__ import annotations

import subprocess
import tarfile
from pathlib import Path
import tempfile
import unittest
import zipfile


ROOT = Path(__file__).resolve().parents[1]
NEEDLES = (
    "".join(("veri", "pact")).casefold(),
    " ".join(("orchestra", "build", "protocol")).casefold(),
)
SOURCE_EXCLUDES = {".git", ".venv", "__pycache__", "build", "dist"}


def _is_source_deliverable(path: Path) -> bool:
    relative = path.relative_to(ROOT)
    return not any(
        part in SOURCE_EXCLUDES or part.endswith((".egg-info", ".pyc"))
        for part in relative.parts
    )


def _text_has_retired_identity(data: bytes) -> bool:
    text = data.decode("utf-8", errors="ignore").casefold()
    return any(needle in text for needle in NEEDLES)


class ZeroResidueTests(unittest.TestCase):
    def test_source_tree_has_zero_retired_identity_residue(self) -> None:
        path_hits: list[str] = []
        content_hits: list[str] = []
        for path in ROOT.rglob("*"):
            if not _is_source_deliverable(path):
                continue
            if any(needle in path.name.casefold() for needle in NEEDLES):
                path_hits.append(str(path.relative_to(ROOT)))
            if path.is_file() and _text_has_retired_identity(path.read_bytes()):
                content_hits.append(str(path.relative_to(ROOT)))
        self.assertEqual([], path_hits)
        self.assertEqual([], content_hits)

    def test_built_packages_have_zero_retired_identity_residue(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            output_dir = Path(temp_dir)
            subprocess.run(
                ["uv", "build", "--out-dir", str(output_dir)],
                cwd=ROOT,
                check=True,
                capture_output=True,
                text=True,
            )
            archives = sorted(
                path
                for path in output_dir.iterdir()
                if path.suffix == ".whl" or path.name.endswith(".tar.gz")
            )
            self.assertEqual(2, len(archives), [path.name for path in archives])
            self.assertEqual({".whl", ".gz"}, {path.suffix for path in archives})
            hits: list[str] = []
            for archive in archives:
                if archive.suffix == ".whl":
                    with zipfile.ZipFile(archive) as package:
                        for name in package.namelist():
                            if any(needle in name.casefold() for needle in NEEDLES) or _text_has_retired_identity(package.read(name)):
                                hits.append(f"{archive.name}:{name}")
                elif archive.name.endswith(".tar.gz"):
                    with tarfile.open(archive, "r:gz") as package:
                        for member in package.getmembers():
                            stream = package.extractfile(member) if member.isfile() else None
                            data = stream.read() if stream is not None else b""
                            if any(needle in member.name.casefold() for needle in NEEDLES) or _text_has_retired_identity(data):
                                hits.append(f"{archive.name}:{member.name}")
            self.assertEqual([], hits)
