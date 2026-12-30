"""Verify RE-006-i3915-decision-drop-242cd80 (orderbook 0x242cd80..0x242ce68, 232 B)."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-006-i3915-decision-drop-242cd80"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402


class OrderbookDecisionDrop242cd80Tests(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-006-i3915-decision-drop-242cd80/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['Cargo.lock', 'Cargo.toml', 'README.md', 'bodies.bin', 'offline.log', 'placed.bin', 'records.json', 'src/lib.rs', 'src/main.rs', 'verify.py'])
        lines = (PACKET / "MANIFEST.sha256").read_text().splitlines()
        self.assertGreaterEqual(len(lines), 7)
        for line in lines:
            digest, rel = line.split(None, 1)
            actual = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, digest, rel)

    def test_verify_offline_and_controls(self) -> None:
        run = subprocess.run(
            [sys.executable, "-B", str(PACKET / "verify.py")],
            capture_output=True,
            text=True,
        )
        self.assertEqual(run.returncode, 0, f"stdout:\n{run.stdout}\nstderr:\n{run.stderr}")
        self.assertIn("PASS node115-fp-orderbook-decision-drop-242cd80", run.stdout)
        self.assertIn("placed 232/232 B (100.00% raw-equal, 5/5 zero-peeking relocs)", run.stdout)
        self.assertIn("11 mutation controls rejected", run.stdout)

    def test_records_and_byte_progress_compare(self) -> None:
        doc = json.loads((PACKET / "records.json").read_text())
        win = doc["window"]
        self.assertEqual((win["start"], win["end"], win["size"]), (0x242CD80, 0x242CE68, 232))
        self.assertEqual(win["non_reloc_diffs"], 0)
        self.assertEqual(win["unplaced_raw_equal_bytes"], 212)
        self.assertEqual(win["placed_raw_equal_bytes"], 232)
        self.assertEqual(win["relocations_total"], 5)
        self.assertEqual(win["relocations_placed"], 5)
        self.assertEqual(win["relocations_unplaced"], 0)
        self.assertEqual(win["surviving_relocations"], [])
        self.assertEqual(win["placed_body_sha256"], win["target_body_sha256"])

        unplaced = (PACKET / "bodies.bin").read_bytes()
        placed = (PACKET / "placed.bin").read_bytes()
        self.assertEqual(hashlib.sha256(unplaced).hexdigest(), win["source_body_sha256"])
        self.assertEqual(hashlib.sha256(placed).hexdigest(), win["placed_body_sha256"])

        # Compare both unplaced and placed against target via byte_progress.compare
        unplaced_cmp = byte_progress.compare(placed, unplaced, win["relocations"])
        self.assertTrue(unplaced_cmp["relocation_qualified"])
        self.assertEqual(unplaced_cmp["raw_equal_bytes"], 212)
        placed_cmp = byte_progress.compare(placed, placed, win["surviving_relocations"])
        self.assertTrue(placed_cmp["raw_equal"])
        self.assertEqual(placed_cmp["raw_equal_bytes"], 232)


if __name__ == "__main__":
    unittest.main()
