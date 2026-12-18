from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from obveri.receipts import ReceiptStore, ReceiptTampered


class ReceiptStoreTests(unittest.TestCase):
    def test_receipt_is_canonical_content_addressed_and_existing_tamper_blocks(self):
        with tempfile.TemporaryDirectory() as directory:
            store = ReceiptStore(Path(directory) / "receipts")
            body = {
                "format_version": 1,
                "kind": "obveri.closeout.v1",
                "lease_id": "lease-001",
                "candidate_digest": "a" * 64,
                "cleanup": {"pid_absent": True, "declared_ports_absent": True},
            }
            result = store.write(body)
            path = Path(result["receipt_path"])
            raw = path.read_bytes()

            self.assertEqual(hashlib.sha256(raw).hexdigest(), result["receipt_digest"])
            self.assertEqual(json.loads(raw), body)
            self.assertEqual(store.write(body), result)
            self.assertEqual(store.find_for_lease("lease-001"), result)
            self.assertIsNone(store.find_for_lease("lease-missing"))

            path.write_text("{}", encoding="utf-8")
            with self.assertRaises(ReceiptTampered):
                store.find_for_lease("lease-001")


if __name__ == "__main__":
    unittest.main()
