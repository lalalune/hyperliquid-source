"""Verification tests for RE-011-i3917-bridge-relocations-wave1 (Node #115 bridge Relocation Wave 1)."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = ROOT / "research" / "work-items" / "RE-011-i3917-bridge-relocations-wave1"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


class TestBridgeI3917RelocationsWave1115(unittest.TestCase):
    def test_manifest_and_comparison_integrity(self) -> None:
        manifest_path = PACKET_DIR / "MANIFEST.sha256"
        self.assertTrue(manifest_path.is_file(), f"Missing {manifest_path}")
        lines = [ln.strip() for ln in manifest_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(lines), 5)
        for line in lines:
            expected_sha, rel_name = line.split(None, 1)
            fpath = PACKET_DIR / rel_name
            self.assertTrue(fpath.is_file(), f"Missing manifest file {fpath}")
            self.assertEqual(hashlib.sha256(fpath.read_bytes()).hexdigest(), expected_sha)

        comp = json.loads((PACKET_DIR / "comparison.json").read_text(encoding="utf-8"))
        self.assertEqual(comp["work_item"], "RE-011-i3917-bridge-relocations-wave1")
        self.assertEqual(comp["component"], "bridge")
        self.assertEqual(comp["issue"], 3917)
        self.assertEqual(comp["target"]["sha256"], TARGET_SHA)
        s = comp["summary"]
        self.assertEqual(s["windows"], 64)
        self.assertEqual(s["total_bytes"], 41187)
        self.assertEqual(s["raw_equal_bytes_before"], 38546)
        self.assertEqual(s["raw_equal_bytes_after"], 39742)
        self.assertEqual(s["raw_equal_gain_bytes"], 1196)
        self.assertEqual(s["raw_equal_windows_after"], 1)
        self.assertEqual(s["non_relocation_diffs_total"], 0)
        self.assertEqual(s["total_relocations"], 707)
        self.assertEqual(s["relocations_placed"], 314)
        self.assertEqual(s["relocations_remaining"], 393)
        self.assertEqual(s["shift8_controls_failed"], 314)
        self.assertEqual(s["bitflip_controls_failed"], 64)
        self.assertEqual(s["va_shift1_controls_failed"], 64)
        self.assertEqual(s["reversibility_verified"], 64)
        self.assertEqual(
            hashlib.sha256((PACKET_DIR / "placed.bin").read_bytes()).hexdigest(),
            s["placed_bin_sha256"],
        )

        # Ensure previous.json contains zero peeking fields (destination / observed_destination)
        prev = json.loads((PACKET_DIR / "previous.json").read_text(encoding="utf-8"))
        self.assertEqual(len(prev), 64)
        for row in prev:
            for r in row["relocations"]:
                self.assertNotIn("destination", r)
                self.assertNotIn("observed_destination", r)
                self.assertNotIn("target_va", r)

    def test_rebuild_check_and_double_build(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-O", "-B", str(PACKET_DIR / "rebuild.py"), "--check", "--double-build"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, f"rebuild.py failed:\n{proc.stdout}\n{proc.stderr}")
        self.assertIn("CHECK_PASS", proc.stdout)


if __name__ == "__main__":
    unittest.main()
