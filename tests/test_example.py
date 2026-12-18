import importlib.util
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from obveri.preflight import LocalPortObserver


class PhaseZeroDemoTests(unittest.TestCase):
    def test_local_port_observer_detects_real_tcp_udp_ipv4_and_ipv6_bindings(self):
        sockets = []
        try:
            families = [(socket.AF_INET, "127.0.0.1")]
            if socket.has_ipv6:
                families.append((socket.AF_INET6, "::1"))
            for family, address in families:
                for socket_type in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
                    bound = socket.socket(family, socket_type)
                    bound.bind((address, 0))
                    if socket_type == socket.SOCK_STREAM:
                        bound.listen(1)
                    sockets.append(bound)
            ports = [bound.getsockname()[1] for bound in sockets]

            observed = LocalPortObserver().listening_pids(ports)

            for bound in sockets:
                port = bound.getsockname()[1]
                protocol = "TCP" if bound.type == socket.SOCK_STREAM else "UDP"
                family = "IPv6" if bound.family == socket.AF_INET6 else "IPv4"
                self.assertTrue(
                    observed[port],
                    f"{protocol}/{family} listener on {port} was not observed",
                )
        finally:
            for bound in sockets:
                bound.close()

    def test_cockpit_preview_serves_ui_at_root_without_exposing_repo_files(self):
        script = ROOT / "examples" / "serve_cockpit.py"
        spec = importlib.util.spec_from_file_location("serve_cockpit", script)
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)

        server = module.create_server("127.0.0.1", 0)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            port = server.server_address[1]
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/") as response:
                html = response.read().decode("utf-8")
                self.assertEqual(response.status, 200)
                self.assertIn("Obveri — Evidence Cockpit Design Prototype", html)
                self.assertIn("DEMO ONLY", html)
                self.assertIn("SAMPLE DECISION · NOT ENFORCED", html)
                self.assertIn("Sample clear path", html)
                self.assertIn("caller-declared digest", html)
                self.assertIn("<code>not owned</code>", html)
                self.assertIn('aria-current="page"', html)
                self.assertIn('data-target="audit"', html)
            for blocked_path in (
                "/README.md",
                "/RESOURCE_LEASE_ARCHITECTURE.md",
                "/RESOURCE_LEASE_DECISION_BRIEF.md",
            ):
                with self.subTest(path=blocked_path):
                    with self.assertRaises(urllib.error.HTTPError) as raised:
                        urllib.request.urlopen(f"http://127.0.0.1:{port}{blocked_path}")
                    self.assertEqual(raised.exception.code, 404)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_documented_flow_separates_admission_from_continuity(self):
        cockpit = (ROOT / "docs" / "phase0-cockpit.html").read_text(encoding="utf-8")
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        architecture = (ROOT / "docs" / "RESOURCE_LEASE_ARCHITECTURE.md").read_text(
            encoding="utf-8"
        )
        brief = (ROOT / "docs" / "RESOURCE_LEASE_DECISION_BRIEF.md").read_text(
            encoding="utf-8"
        )

        self.assertIn("ADMISSION LANE", cockpit)
        self.assertIn("CONTINUITY LANE", cockpit)
        self.assertIn("New scope request", cockpit)
        self.assertIn("Existing lease", cockpit)
        self.assertIn(
            "Admission checks scope conflicts; continuity checks exact runtime identity.",
            cockpit,
        )
        self.assertNotIn(
            "Every visible decision follows durable intent, exact runtime identity",
            cockpit,
        )
        self.assertIn("Admission and continuity are separate contracts", readme)
        self.assertIn("library integration operations, not commands", readme)
        self.assertIn("no atomic reservation", readme)
        self.assertIn("does not detect remote mount types", readme)
        self.assertIn("Implementation boundary", architecture)
        self.assertIn("remains unfulfilled on POSIX", architecture)
        self.assertNotIn("RESOURCE_LEASE_ARCHITECTURE.html", brief)
        self.assertIn("Phase 0 Cockpit", brief)

    def test_demo_exercises_real_observation_reconcile_and_preflight(self):
        with tempfile.TemporaryDirectory() as tmp:
            environment = os.environ.copy()
            environment["PYTHONPATH"] = str(ROOT / "src")
            completed = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "examples" / "phase0_demo.py"),
                    "--directory",
                    tmp,
                ],
                check=False,
                cwd=ROOT,
                env=environment,
                capture_output=True,
                text=True,
                timeout=20,
            )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        result = json.loads(completed.stdout)
        self.assertEqual(result["registered_state"], "ACTIVE")
        self.assertEqual(
            result["reconcile"], {"classification": "MATCH", "state": "ACTIVE"}
        )
        self.assertFalse(result["conflicting_preflight_allowed"])
        self.assertTrue(result["clear_preflight_allowed"])
        self.assertFalse(result["automatic_kill_capability"])
        self.assertEqual(result["audit_chain"], "verified")


if __name__ == "__main__":
    unittest.main()
