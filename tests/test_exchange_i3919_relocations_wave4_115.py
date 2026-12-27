#!/usr/bin/env python3
"""Verification suite for RE-010-i3919-exchange-relocations-wave4 (exchange #3919)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = ROOT / "research/work-items/RE-010-i3919-exchange-relocations-wave4"
REBUILD_PY = PACKET_DIR / "rebuild.py"


class TestRe010I3919ExchangeRelocationsWave4(unittest.TestCase):
    def test_01_zero_peeking_deterministic_check(self) -> None:
        r = subprocess.run(
            [sys.executable, "-B", str(REBUILD_PY), "--check"],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(r.returncode, 0, f"rebuild --check failed:\n{r.stdout}\n{r.stderr}")
        self.assertIn("CHECK OK [RE-010-i3919-exchange-relocations-wave4]:", r.stdout)
        self.assertIn("(0 wrong)", r.stdout)

    def test_02_comparison_schema_and_controls(self) -> None:
        comp = json.loads((PACKET_DIR / "comparison.json").read_text(encoding="utf-8"))
        self.assertEqual(comp["component"], "exchange")
        self.assertEqual(comp["target_sha256"], "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        zp = comp["zero_peeking"]
        self.assertEqual(zp["target_text_reads_during_prediction"], 0)
        self.assertTrue(zp["witness_target_disjoint"])
        self.assertTrue(zp["witnesses_strictly_non_s5"])
        s = comp["summary"]
        self.assertEqual(s["mismatches"], 0)
        self.assertGreater(s["raw_equal_gain_bytes"], 0)
        self.assertEqual(s["window_count"], len(comp["records"]))
        for rec in comp["records"]:
            self.assertIsInstance(rec["start"], int)
            self.assertIsInstance(rec["end"], int)
            self.assertIsInstance(rec["source_offset"], int)
            self.assertEqual(len(rec["source_body_sha256"]), 64)
            self.assertEqual(rec["non_reloc_diff_bytes"], 0)
            for rel in rec["relocations"]:
                self.assertIsInstance(rel["offset"], int)
                self.assertEqual(rel["width"], 4)
                self.assertIsInstance(rel["kind"], int)
                self.assertIsInstance(rel["addend"], int)
        nc = comp["negative_controls"]
        self.assertEqual(nc["va_plus_1_shift_detected"], nc["sample_size"])
        self.assertEqual(nc["tva_plus_4_perturb_detected"], nc["sample_size"])
        self.assertEqual(nc["non_reloc_bitflip_detected"], nc["sample_size"])
        self.assertEqual(nc["truncation_detected"], nc["sample_size"])
        self.assertEqual(nc["reversibility_verified"], s["window_count"])

    def test_03_manifest_integrity(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-i3919-exchange-relocations-wave4/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'comparison.json', 'placed.bin', 'rebuild.py', 'specs.json'])
        lines = [ln.strip() for ln in (PACKET_DIR / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(lines), 5)

    def test_04_self_evidence_guard_present(self) -> None:
        src = REBUILD_PY.read_text(encoding="utf-8")
        self.assertIn("SELF_EVIDENCE", src)
        self.assertIn("AuditedTextReader", src)


if __name__ == "__main__":
    unittest.main()
