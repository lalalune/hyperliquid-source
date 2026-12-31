#!/usr/bin/env python3
"""End-to-end verification tests for RE-006 #3915 TWAP add twins (0x5a10870 & 0x5a10b10)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORK_ITEM = ROOT / "research/work-items/RE-006-i3915-twap-add-twins-5a10870"
VERIFY_PY = WORK_ITEM / "verify.py"
EXPECTED_MANIFEST_ENTRIES = ('README.md', 'bodies.bin', 'comparison.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/dep/Cargo.toml', 'harness/dep/src/lib.rs', 'harness/src/main.rs', 'records.json', 'verify.py')


class TestOrderbookTwapAddTwins5a10870(unittest.TestCase):
    def test_01_check_stored_artifacts_and_controls(self) -> None:
        r = subprocess.run(
            [sys.executable, "-B", str(VERIFY_PY), "--check", "--controls"],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(r.returncode, 0, f"verify --check failed:\n{r.stdout}\n{r.stderr}")
        self.assertIn("CHECK OK:", r.stdout)
        self.assertIn("1304/1322 B (98.64%) raw-equal", r.stdout)
        self.assertIn("0 non-reloc diffs", r.stdout)

    def test_02_schema_and_zero_peeking_metadata(self) -> None:
        rec_doc = json.loads((WORK_ITEM / "records.json").read_text(encoding="utf-8"))
        cmp_doc = json.loads((WORK_ITEM / "comparison.json").read_text(encoding="utf-8"))
        self.assertEqual(rec_doc["target_sha256"], "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        self.assertEqual(len(rec_doc["records"]), 2)
        for rec, expected_off in zip(rec_doc["records"], [0, 661]):
            self.assertEqual(rec["component"], "orderbook")
            self.assertIsInstance(rec["start"], int)
            self.assertIsInstance(rec["end"], int)
            self.assertEqual(rec["end"] - rec["start"], 661)
            self.assertEqual(rec["source_offset"], expected_off)
            self.assertEqual(len(rec["source_body_sha256"]), 64)
            for rel in rec["relocations"]:
                self.assertIsInstance(rel["offset"], int)
                self.assertEqual(rel["width"], 4)
                self.assertIsInstance(rel["kind"], int)
                self.assertIsInstance(rel["addend"], int)
        self.assertEqual(cmp_doc["zero_peeking"]["target_text_reads_during_prediction"], 0)
        self.assertTrue(cmp_doc["zero_peeking"]["anchors_strictly_non_orderbook"])

    def test_03_offline_rebuild_rust_tests_and_negative_controls(self) -> None:
        cmd = [sys.executable, "-B", str(VERIFY_PY), "--rebuild", "--controls"]
        if os.environ.get("HL_DOUBLE_BUILD", "1") != "0":
            cmd.append("--double-build")
        manifest = (WORK_ITEM / 'MANIFEST.sha256').read_text(encoding="utf-8").splitlines()
        self.assertEqual(
            sorted(line.split(None, 1)[1].strip().lstrip("*") for line in manifest if line.strip()),
            sorted(EXPECTED_MANIFEST_ENTRIES))
        tracked = ["bodies.bin", "records.json", "comparison.json", "MANIFEST.sha256"]
        before = {
            name: ((WORK_ITEM / name).read_bytes(), (WORK_ITEM / name).stat().st_mtime_ns)
            for name in tracked
        }
        r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, f"verify --rebuild failed:\n{r.stdout}\n{r.stderr}")
        self.assertIn("REBUILD OK:", r.stdout)
        self.assertIn("1304/1322 B (98.64%) raw-equal", r.stdout)
        for name, (orig_bytes, orig_mtime) in before.items():
            p = WORK_ITEM / name
            self.assertEqual(p.read_bytes(), orig_bytes, f"{name} bytes modified by read-only --rebuild")
            self.assertEqual(p.stat().st_mtime_ns, orig_mtime, f"{name} mtime modified by read-only --rebuild")


if __name__ == "__main__":
    unittest.main()
