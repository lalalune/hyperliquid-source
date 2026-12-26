"""Regression test for RE-012-node115-consensus-l1map-get-p01 (node #115)."""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-node115-consensus-l1map-get-p01"


class ConsensusL1MapGetP01Tests(unittest.TestCase):
    def test_manifest_and_offline_lock(self) -> None:
        self.assertNotIn("registry+", (PACKET / "harness/Cargo.lock").read_text())
        rows = (PACKET / "MANIFEST.sha256").read_text().split("\n")
        rows = [r.split("  ", 1) for r in rows if r]
        self.assertEqual({rel for _, rel in rows}, {'README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/lib.rs', 'harness/src/main.rs', 'offline.log', 'placed.bin', 'records.json', 'verify.py'})
        for digest, rel in rows:
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)

    def test_self_test(self) -> None:
        out = subprocess.check_output([sys.executable, str(PACKET / "verify.py"), "--self-test"], text=True)
        doc = json.loads(out)
        self.assertEqual(doc["summary"]["window_count"], 2)
        self.assertEqual(doc["summary"]["total_bytes"], 462)
        self.assertTrue(all(doc["negative_controls"].values()))


if __name__ == "__main__":
    unittest.main()
