"""Tests for RE-009-i3910-storage-relocations-raw-equal (Node #115 storage Wave 1 raw-equal)."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-i3910-storage-relocations-raw-equal"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


class StorageRelocationsWave1Test(unittest.TestCase):
    def test_rebuild_verify_and_negative_controls(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-B", str(PACKET / "rebuild.py"), "--verify"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("29/29 storage windows", proc.stdout)
        self.assertIn("100.00% raw-equal", proc.stdout)

    def test_comparison_json_and_manifest_integrity(self) -> None:
        comp = json.loads((PACKET / "comparison.json").read_text())
        self.assertEqual(comp["component"], "storage")
        self.assertEqual(comp["issue"], 3910)
        self.assertEqual(comp["target_sha256"], TARGET_SHA)
        self.assertEqual(comp["windows_total"], 29)
        self.assertEqual(comp["windows_raw_equal"], 29)
        self.assertEqual(comp["bytes_total"], 6858)
        self.assertEqual(comp["placed_raw_equal_bytes"], 6858)
        self.assertEqual(comp["relocations_placed_total"], 44)
        self.assertEqual(len(comp["records"]), 29)

        nc = comp["negative_controls"]
        self.assertEqual(nc["reloc_shift_plus8_mismatches"], 44)
        self.assertEqual(nc["reloc_shift_plus8_total"], 44)
        self.assertEqual(nc["jt_shift_plus4_mismatches"], 11)
        self.assertEqual(nc["jt_shift_plus4_total"], 11)
        self.assertEqual(nc["bitflip_mismatches"], 29)
        self.assertEqual(nc["reversal_mismatches"], 29)

        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-i3910-storage-relocations-raw-equal/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'comparison.json', 'placed.bin', 'rebuild.py'])
        manifest_lines = [
            line.strip()
            for line in (PACKET / "MANIFEST.sha256").read_text().splitlines()
            if line.strip()
        ]
        self.assertGreaterEqual(len(manifest_lines), 4)
        for line in manifest_lines:
            digest, rel = line.split("  ", 1)
            p = PACKET / rel
            self.assertTrue(p.is_file(), f"missing manifest entry {rel}")
            self.assertEqual(hashlib.sha256(p.read_bytes()).hexdigest(), digest, rel)


if __name__ == "__main__":
    unittest.main()
