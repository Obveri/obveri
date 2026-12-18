from __future__ import annotations

import re
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INDEX = ROOT / "index.html"
THAI_INDEX = ROOT / "website" / "th" / "index.html"
SITE_CSS = ROOT / "website" / "assets" / "site.css"
SITE_JS = ROOT / "website" / "assets" / "site.js"
PYPROJECT = ROOT / "pyproject.toml"


def _relative_luminance(hex_color: str) -> float:
    channels = [int(hex_color[index : index + 2], 16) / 255 for index in (1, 3, 5)]
    linear = [value / 12.92 if value <= 0.04045 else ((value + 0.055) / 1.055) ** 2.4 for value in channels]
    return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]


def _contrast_ratio(first: str, second: str) -> float:
    high, low = sorted((_relative_luminance(first), _relative_luminance(second)), reverse=True)
    return (high + 0.05) / (low + 0.05)


class LandingPageContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.html = INDEX.read_text(encoding="utf-8")
        cls.thai_html = THAI_INDEX.read_text(encoding="utf-8") if THAI_INDEX.is_file() else ""
        cls.css = SITE_CSS.read_text(encoding="utf-8")
        cls.javascript = SITE_JS.read_text(encoding="utf-8")
        cls.normalized = " ".join(cls.html.split())
        with PYPROJECT.open("rb") as handle:
            cls.version = tomllib.load(handle)["project"]["version"]

    def test_uses_obveri_launch_identity_without_redirect(self) -> None:
        self.assertIn("<title>Obveri — Observe. Verify. Proceed.</title>", self.html)
        self.assertIn("Obveri · Observe. Verify. Proceed.", self.html)
        self.assertNotIn('http-equiv="refresh"', self.html.lower())
        self.assertNotIn("docs/evidence-cockpit.html", self.html)

    def test_hero_leads_with_user_visible_outcomes(self) -> None:
        self.assertIn("Know what your AI agents left behind.", self.html)
        self.assertIn("which agent owns each process, port and worktree", self.html)
        for outcome in (
            "Identify who owns a port",
            "Find previews still running",
            "Verify a worktree is safe to remove",
            "Leave unknown processes untouched",
        ):
            with self.subTest(outcome=outcome):
                self.assertIn(outcome, self.html)

    def test_english_and_thai_pages_are_reciprocal_localizations(self) -> None:
        self.assertTrue(THAI_INDEX.is_file())
        self.assertIn('<html lang="en">', self.html)
        self.assertIn('<html lang="th">', self.thai_html)
        for page in (self.html, self.thai_html):
            self.assertIn('<link rel="alternate" hreflang="en" href="https://obveri.com/">', page)
            self.assertIn('<link rel="alternate" hreflang="th" href="https://obveri.com/th/">', page)
        self.assertIn('<link rel="canonical" href="https://obveri.com/th/">', self.thai_html)
        self.assertIn('href="/th/"', self.html)
        self.assertIn('href="/"', self.thai_html)

    def test_thai_page_explains_the_problem_before_the_mechanism(self) -> None:
        required = (
            "AI ทำงานจบแล้ว แต่อะไรยังค้างอยู่ในเครื่อง?",
            "รู้ว่าใครใช้ port อยู่",
            "เจอ preview server ที่ยังไม่ปิด",
            "ตรวจว่า worktree ลบได้จริง",
            "ไม่แตะ process ที่ไม่รู้เจ้าของ",
            "หลักฐานครบจึงให้ไปต่อ",
            "งาน Local ความเสี่ยงต่ำ",
        )
        for text in required:
            with self.subTest(text=text):
                self.assertIn(text, self.thai_html)

    def test_alpha_scope_and_limits_are_explicit(self) -> None:
        required_claims = (
            "Windows trusted-user Alpha",
            "INVITE ONLY",
            "LOCAL LOW-RISK WORK",
            "Production or deployment enforcement",
            "macOS / Linux managed lifecycle",
            "Hostile same-user isolation",
        )
        for claim in required_claims:
            with self.subTest(claim=claim):
                self.assertIn(claim, self.html)

    def test_page_version_matches_package_version(self) -> None:
        self.assertIn(f"Alpha · {self.version}", self.html)

    def test_modal_contains_keyboard_focus_while_open(self) -> None:
        compact = "".join(self.javascript.split())
        self.assertIn("setBackgroundInert(true)", compact)
        self.assertIn("setBackgroundInert(false)", compact)
        self.assertIn("event.key==='Tab'", compact)
        self.assertIn("event.preventDefault();closeButton.focus()", compact)

    def test_evidence_console_has_three_accessible_tabs_and_panels(self) -> None:
        self.assertIn('role="tablist"', self.html)
        self.assertIn(
            'class="receipt" role="region" aria-label="Illustrative Obveri evidence console"',
            self.html,
        )
        self.assertEqual(3, len(re.findall(r'<button[^>]*role="tab"', self.html)))
        self.assertEqual(3, len(re.findall(r'<div[^>]*role="tabpanel"', self.html)))
        for name in ("events", "receipt", "boundary"):
            self.assertIn(f'id="panel-{name}"', self.html)
            self.assertIn(f'aria-controls="panel-{name}"', self.html)

    def test_preview_cta_has_no_network_submission(self) -> None:
        lowered = (self.html + self.javascript).lower()
        self.assertNotIn("<form", lowered)
        self.assertNotIn("fetch(", lowered)
        self.assertNotIn("xmlhttprequest", lowered)
        for network_primitive in (
            "navigator.sendbeacon",
            "websocket(",
            "eventsource(",
            'createelement("script")',
            "createelement('script')",
            "location.assign(",
            "location.replace(",
        ):
            with self.subTest(network_primitive=network_primitive):
                self.assertNotIn(network_primitive, lowered)
        self.assertNotRegex(lowered, r'<script[^>]+src=["\']https?')
        self.assertIn('<script src="/assets/site.js" defer></script>', self.html)
        self.assertIn("NO DATA SENT", self.html)

    def test_footer_text_meets_wcag_aa_normal_text_contrast(self) -> None:
        background = re.search(r"--bg:(#[0-9a-fA-F]{6})", self.css)
        footer = re.search(r"\.footer\{[^}]*color:(#[0-9a-fA-F]{6})", self.css)
        self.assertIsNotNone(background)
        self.assertIsNotNone(footer)
        assert background is not None and footer is not None
        self.assertGreaterEqual(_contrast_ratio(background.group(1), footer.group(1)), 4.5)


if __name__ == "__main__":
    unittest.main()
