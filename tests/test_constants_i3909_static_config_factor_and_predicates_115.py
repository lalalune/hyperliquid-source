"""Offline verification and negative controls for RE-015-i3909-static-config-factor-and-predicates (Issue #3909)."""

from __future__ import annotations

import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-015-i3909-static-config-factor-and-predicates"

sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(PACKET))
import rebuild  # noqa: E402


class ConstantsStaticConfigConsumersTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.img = rebuild.NodeImage()
        cls.comp = json.loads((PACKET / "linked-comparison.json").read_text(encoding="utf-8"))

    def test_manifest_sha256_complete(self) -> None:
        lines = (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
        self.assertEqual({line.split("  ", 1)[1] for line in lines if line.strip()}, {'README.md', 'lib.rs', 'rebuild.py', 'linked-code.bin', 'linked-comparison.json', 'offline.log'})
        for line in lines:
            if not line.strip():
                continue
            want, rel = line.split("  ", 1)
            target = PACKET / rel
            self.assertTrue(target.is_file(), f"missing {rel}")
            self.assertEqual(hashlib.sha256(target.read_bytes()).hexdigest(), want, f"mismatch {rel}")

    def test_live_rebuild_and_committed_check(self) -> None:
        summary = rebuild.check_committed(self.img)
        self.assertEqual(summary["new_windows"], 2)
        self.assertEqual(summary["total_bytes"], 175)
        self.assertEqual(summary["raw_equal_windows"], 2)
        self.assertEqual(summary["placed_relocations"], 9)
        self.assertEqual(summary["residual_relocations"], 0)
        # Live rustc +1.95.0 rebuild matches committed linked-code.bin byte-for-byte
        comp2, blob2, _ = rebuild.build_and_verify(self.img, ROOT / "research/byte-windows.json")
        self.assertEqual(blob2, (PACKET / "linked-code.bin").read_bytes())
        self.assertEqual(comp2["summary"], self.comp["summary"])


if __name__ == "__main__":
    unittest.main()
