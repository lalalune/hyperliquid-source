"""Regression tests for RE-012-i3927-node-runtime-first-party-logic-wave14 (node #115)."""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = REPO_ROOT / "research/work-items/RE-012-i3927-node-runtime-first-party-logic-wave14"


class NodeRuntimeWave14Tests(unittest.TestCase):
    def test_manifest_and_offline_lockfile(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-i3927-node-runtime-first-party-logic-wave14/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/dep/Cargo.toml', 'harness/dep/src/lib.rs', 'harness/src/main.rs', 'placed.bin', 'records.json', 'verify.py'])
        lock = (PACKET_DIR / "harness/Cargo.lock").read_text(encoding="utf-8")
        self.assertNotIn("registry+", lock)
        manifest = PACKET_DIR / "MANIFEST.sha256"
        lines = [l.strip() for l in manifest.read_text(encoding="utf-8").splitlines() if l.strip()]
        self.assertGreaterEqual(len(lines), 8)
        for line in lines:
            digest, rel = line.split("  ", 1)
            actual = hashlib.sha256((PACKET_DIR / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, digest, f"SHA-256 mismatch for {rel}")

    def test_verify_self_test(self) -> None:
        out = subprocess.check_output(
            [sys.executable, str(PACKET_DIR / "verify.py"), "--self-test"],
            text=True,
        )
        data = json.loads(out)
        self.assertEqual(data["summary"]["window_count"], 11)
        self.assertEqual(data["summary"]["total_bytes"], 9538)
        self.assertEqual(data["summary"]["non_relocation_diffs"], 0)
        self.assertTrue(all(data["negative_controls"].values()))


if __name__ == "__main__":
    unittest.main()
