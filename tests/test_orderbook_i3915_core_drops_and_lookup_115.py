"""Offline verification tests for RE-006-i3915-orderbook-core-drops-and-lookup (Issue #3915, Batch 1)."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = REPO_ROOT / "research" / "work-items" / "RE-006-i3915-orderbook-core-drops-and-lookup"
REBUILD_PY = PACKET_DIR / "rebuild.py"
MANIFEST = PACKET_DIR / "MANIFEST.sha256"
RECORDS_JSON = PACKET_DIR / "records.json"


class TestOrderbookI3915CoreDropsAndLookup115(unittest.TestCase):
    def test_manifest_sha256_entries(self) -> None:
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in MANIFEST.read_text(encoding="utf-8").splitlines() if line.strip()}, {'README.md', 'bodies.bin', 'jem_drops/Cargo.lock', 'jem_drops/Cargo.toml', 'jem_drops/src/bin_a.rs', 'jem_drops/src/bin_b.rs', 'offline.log', 'rebuild.py', 'records.json', 'spot_lookup.rs', 'stubs.rs'})
        self.assertTrue(MANIFEST.is_file(), f"Missing {MANIFEST}")
        lines = [
            ln.strip()
            for ln in MANIFEST.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        self.assertGreaterEqual(len(lines), 8)
        for ln in lines:
            want, rel = ln.split("  ", 1)
            p = PACKET_DIR / rel
            self.assertTrue(p.is_file(), f"Missing manifest file {rel}")
            got = hashlib.sha256(p.read_bytes()).hexdigest()
            self.assertEqual(got, want, f"Digest mismatch for {rel}")

    def test_records_summary_and_disjointness(self) -> None:
        doc = json.loads(RECORDS_JSON.read_text(encoding="utf-8"))
        self.assertEqual(doc["work_item"], "RE-006-i3915-orderbook-core-drops-and-lookup")
        self.assertEqual(doc["component"], "orderbook")
        self.assertEqual(
            doc["target"]["sha256"],
            "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301",
        )
        s = doc["summary"]
        self.assertEqual(s["windows"], 64)
        self.assertEqual(s["bytes"], 7489)
        self.assertEqual(s["relocation_qualified_windows"], 64)
        self.assertEqual(s["equal_non_relocation_bytes"], s["non_relocation_bytes"])
        intervals = sorted((r["start"], r["end"]) for r in doc["records"])
        for (_, pe), (ns, _) in zip(intervals, intervals[1:]):
            self.assertLessEqual(pe, ns, "Overlapping intervals in records.json")

    def test_verify_only_staged_coverage_and_negative_controls(self) -> None:
        proc = subprocess.run(
            [
                sys.executable,
                "-B",
                str(REBUILD_PY),
                "--verify-only",
                "--staged-check",
                "--self-test",
            ],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            proc.returncode,
            0,
            f"rebuild.py failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
        )
        self.assertIn("VERIFY PASS: 64 FDEs (7,489 B", proc.stdout)
        self.assertIn("STAGED ORDERBOOK COVERAGE:", proc.stdout)
        self.assertIn("SELF-TEST PASS:", proc.stdout)
        self.assertIn('"bit_flips_rejected": 64', proc.stdout)


if __name__ == "__main__":
    unittest.main()
