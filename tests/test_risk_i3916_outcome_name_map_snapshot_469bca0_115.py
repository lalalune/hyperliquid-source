#!/usr/bin/env python3
"""End-to-end verification tests for RE-007 #3916 risk named L1Map snapshot (0x469bca0, 384 B, 100.00% raw-equal)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORK_ITEM = ROOT / "research/work-items/RE-007-i3916-outcome-name-map-snapshot-469bca0"
VERIFY_PY = WORK_ITEM / "verify.py"


class TestRiskOutcomeNameMapSnapshot469bca0(unittest.TestCase):
    def test_01_check_stored_artifacts_and_controls(self) -> None:
        r = subprocess.run(
            [sys.executable, "-B", str(VERIFY_PY), "--check", "--controls"],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(r.returncode, 0, f"verify --check failed:\n{r.stdout}\n{r.stderr}")
        self.assertIn("CHECK OK:", r.stdout)
        self.assertIn("384/384 B (100.0%) raw-equal", r.stdout)
        self.assertIn("0 non-reloc diffs", r.stdout)

    def test_02_schema_and_zero_peeking_metadata(self) -> None:
        rec_doc = json.loads((WORK_ITEM / "records.json").read_text(encoding="utf-8"))
        cmp_doc = json.loads((WORK_ITEM / "comparison.json").read_text(encoding="utf-8"))
        self.assertEqual(rec_doc["target_sha256"], "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        self.assertEqual(len(rec_doc["records"]), 1)
        rec = rec_doc["records"][0]
        self.assertEqual(rec["id"], "node115-fp-i3916-outcome-name-map-snapshot-469bca0")
        self.assertEqual(rec["component"], "risk")
        self.assertEqual(rec["start"], 0x469BCA0)
        self.assertEqual(rec["end"], 0x469BE20)
        self.assertEqual(rec["source_offset"], 0)
        self.assertEqual(len(rec["source_body_sha256"]), 64)
        self.assertEqual(rec["relocations"], [])
        self.assertEqual(cmp_doc["zero_peeking"]["target_text_reads_during_prediction"], 0)
        self.assertTrue(cmp_doc["zero_peeking"]["anchors_strictly_non_risk"])
        self.assertEqual(len(cmp_doc["records"][0]["placed_relocations"]), 6)

    def test_03_offline_readonly_rebuild_rust_tests_and_controls(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-i3916-outcome-name-map-snapshot-469bca0/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'comparison.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'records.json', 'verify.py'])
        cmd = [sys.executable, "-B", str(VERIFY_PY), "--rebuild", "--controls"]
        if os.environ.get("HL_DOUBLE_BUILD", "1") != "0":
            cmd.append("--double-build")
        tracked = ["bodies.bin", "records.json", "comparison.json", "MANIFEST.sha256"]
        before = {
            name: ((WORK_ITEM / name).read_bytes(), (WORK_ITEM / name).stat().st_mtime_ns)
            for name in tracked
        }
        r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, f"verify --rebuild failed:\n{r.stdout}\n{r.stderr}")
        self.assertIn("REBUILD OK:", r.stdout)
        self.assertIn("384/384 B (100.0%) raw-equal", r.stdout)
        for name, (orig_bytes, orig_mtime) in before.items():
            p = WORK_ITEM / name
            self.assertEqual(p.read_bytes(), orig_bytes, f"{name} bytes modified by read-only --rebuild")
            self.assertEqual(p.stat().st_mtime_ns, orig_mtime, f"{name} mtime modified by read-only --rebuild")


if __name__ == "__main__":
    unittest.main()
