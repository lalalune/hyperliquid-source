"""Tests for RE-006-i3915-books-order-eval-and-pair-wave2 (Node #115 orderbook #3915)."""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-006-i3915-books-order-eval-and-pair-wave2"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


class OrderbookBooksWave2Test(unittest.TestCase):
    def test_manifest_and_records_bind_node115(self) -> None:
        manifest = PACKET / "MANIFEST.sha256"
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-006-i3915-books-order-eval-and-pair-wave2/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'main.rs', 'records.json', 'stubs.rs', 'verify.py'])
        lines = [l.strip() for l in manifest.read_text(encoding="utf-8").splitlines() if l.strip()]
        self.assertGreaterEqual(len(lines), 6)
        for line in lines:
            want, rel = line.split("  ", 1)
            got = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(got, want, f"digest mismatch for {rel}")

        rec = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
        self.assertEqual(rec["target_sha256"], TARGET_SHA256)
        self.assertEqual(rec["component"], "orderbook")
        self.assertEqual(rec["issue"], 3915)
        self.assertEqual(rec["summary"]["windows"], 3)
        self.assertEqual(rec["summary"]["total_bytes"], 1093)
        self.assertEqual(rec["summary"]["non_relocation_diffs"], 0)

    def test_deterministic_double_build_and_negative_controls(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-B", str(PACKET / "verify.py"), "--double-build", "--self-test"],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")
        self.assertIn("PASS RE-006-i3915-books-order-eval-and-pair-wave2", proc.stdout)
        self.assertIn("0 diffs", proc.stdout)


if __name__ == "__main__":
    unittest.main()
