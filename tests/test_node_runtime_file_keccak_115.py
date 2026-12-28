"""Regression test for RE-012-node115-node-runtime-file-keccak-p01 (node 115, 0x15b8b50)."""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-node115-node-runtime-file-keccak-p01"


class NodeRuntimeFileKeccakTests(unittest.TestCase):
    def test_manifest_and_offline_lock(self) -> None:
        self.assertNotIn("registry+", (PACKET / "harness/Cargo.lock").read_text())
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-node-runtime-file-keccak-p01/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/base/Cargo.toml', 'harness/base/src/lib.rs', 'harness/src/main.rs', 'offline.log', 'placed.bin', 'records.json', 'verify.py'])
        rows = [r.split("  ", 1) for r in (PACKET / "MANIFEST.sha256").read_text().split("\n") if r]
        self.assertGreaterEqual(len(rows), 11)
        for digest, rel in rows:
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)

    def test_self_test(self) -> None:
        out = subprocess.check_output([sys.executable, str(PACKET / "verify.py"), "--self-test"], text=True)
        doc = json.loads(out)
        self.assertEqual(doc["summary"]["window_count"], 1)
        self.assertEqual(doc["summary"]["total_bytes"], 371)
        self.assertEqual(doc["summary"]["non_relocation_diffs"], 0)
        self.assertTrue(all(doc["negative_controls"].values()))

    def test_log_has_double_build_and_callee(self) -> None:
        log = (PACKET / "offline.log").read_text()
        self.assertIn("double build: identical bodies", log)
        self.assertIn("15b8b50 -> 15022a0 c115: 115 bytes", log)


if __name__ == "__main__":
    unittest.main()
