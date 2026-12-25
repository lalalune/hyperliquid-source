#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Unit tests for RE-012-i3927-node-runtime-iter-wave1 (+948 B, #3927)."""
from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
PACKET = ROOT / "research/work-items/RE-012-i3927-node-runtime-iter-wave1"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402


class TestNodeRuntimeI3927IterWave1(unittest.TestCase):
    def test_records_schema_and_live_non_overlap(self) -> None:
        doc = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
        self.assertEqual(doc["total_windows"], 2)
        self.assertEqual(doc["total_bytes"], 948)
        self.assertEqual(doc["total_relocations"], 12)
        self.assertEqual(
            doc["target_sha256"],
            "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301",
        )
        expected_components = {
            "node115-fp-i3927-l1map-iter-values-collect-5b8daf0": "node-runtime",
            "node115-fp-i3927-slice-filter-map-collect-5b76970": "foundation",
        }
        for rec in doc["records"]:
            self.assertIsInstance(rec["start"], int)
            self.assertIsInstance(rec["end"], int)
            self.assertEqual(rec["component"], expected_components[rec["id"]])
            self.assertEqual(rec["non_reloc_diff_bytes"], 0)
            self.assertTrue(rec["relocation_qualified"])
            self.assertEqual(rec["body_sha256"], rec["source_body_sha256"])
            self.assertEqual(rec["augmentation"], "zPLR")
            for rel in rec["relocations"]:
                self.assertEqual(sorted(rel.keys()), ["addend", "kind", "offset", "width"])
                self.assertEqual(rel["width"], 4)

        cov = byte_progress.load_registry(ROOT)
        registered_ids = {rec["id"] for rec in doc["records"]}
        for w in cov.get("windows", []):
            if w.get("id") in registered_ids:
                continue
            ws = int(w["start"], 16) if isinstance(w["start"], str) else int(w["start"])
            we = int(w["end"], 16) if isinstance(w["end"], str) else int(w["end"])
            for rec in doc["records"]:
                self.assertFalse(
                    max(ws, rec["start"]) < min(we, rec["end"]),
                    f"overlap between {rec['id']} and {w.get('id')} ({hex(ws)}..{hex(we)})",
                )

    def test_rebuild_double_build_and_controls(self) -> None:
        proc = subprocess.run(
            [
                sys.executable,
                "-O",
                "-B",
                str(PACKET / "verify.py"),
                "--check",
                "--double-build",
                "--controls",
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
        self.assertIn("PASS windows=2 bytes=948", proc.stdout)
        self.assertIn("cfi_lsda=EXACT", proc.stdout)
        self.assertIn("rust_tests=(3 passed; 0 failed)", proc.stdout)


if __name__ == "__main__":
    unittest.main()
