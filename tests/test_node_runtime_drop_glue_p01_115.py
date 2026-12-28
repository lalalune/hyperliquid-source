"""Regression test for RE-012-node115-node-runtime-drop-glue-p01 (node #115)."""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-node115-node-runtime-drop-glue-p01"


class DropGlueP01Tests(unittest.TestCase):
    def test_manifest_and_offline_lock(self) -> None:
        self.assertNotIn("registry+", (PACKET / "harness/Cargo.lock").read_text())
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-node-runtime-drop-glue-p01/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/dep/Cargo.toml', 'harness/dep/src/lib.rs', 'harness/nr/Cargo.toml', 'harness/nr/src/b31.rs', 'harness/nr/src/base.rs', 'harness/nr/src/c137.rs', 'harness/nr/src/c33.rs', 'harness/nr/src/d36.rs', 'harness/nr/src/e42.rs', 'harness/nr/src/f62.rs', 'harness/nr/src/k109.rs', 'harness/nr/src/lib.rs', 'harness/nr/src/o187.rs', 'harness/nr/src/q193.rs', 'harness/nr/src/r291.rs', 'harness/nr/src/r291b.rs', 'harness/nr/src/tags.rs', 'harness/one/Cargo.toml', 'harness/one/src/i102.rs', 'harness/one/src/lib.rs', 'harness/one/src/p188.rs', 'harness/src/main.rs', 'offline.log', 'placed.bin', 'records.json', 'verify.py'])
        rows = (PACKET / "MANIFEST.sha256").read_text().split("\n")
        rows = [r.split("  ", 1) for r in rows if r]
        self.assertGreaterEqual(len(rows), 27)
        for digest, rel in rows:
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)

    def test_self_test(self) -> None:
        out = subprocess.check_output([sys.executable, str(PACKET / "verify.py"), "--self-test"], text=True)
        doc = json.loads(out)
        self.assertEqual(doc["summary"]["window_count"], 24)
        self.assertEqual(doc["summary"]["total_bytes"], 2692)
        self.assertTrue(all(doc["negative_controls"].values()))


if __name__ == "__main__":
    unittest.main()
