# SPDX-License-Identifier: MIT
"""Replay the two link sends against a read-only node #115 image."""
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-i3926-link-fanout"
UNWIND = ROOT / "research/work-items/RE-002-i11364-unwind-sweep-link-fanout"


class LinkFanout(unittest.TestCase):
    def test_rust_channels_match_the_recorded_deliveries(self):
        with tempfile.TemporaryDirectory() as target:
            run = subprocess.run([
                "cargo", "+1.95.0", "test", "--locked", "--offline", "--message-format", "short",
                "--manifest-path", PACKET / "Cargo.toml", "--target-dir", target, "--lib",
                "--", "--exact", "tests::recorded_deliveries", "--test-threads=1", "--color", "never",
            ], cwd=ROOT, text=True, capture_output=True)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertIn("test tests::recorded_deliveries ... ok", run.stdout)
            self.assertIn("1 passed; 0 failed", run.stdout)

    def test_broadcast_unwind_and_controls(self):
        output = subprocess.check_output([sys.executable, "-B", str(UNWIND / "verify.py")], cwd=ROOT, text=True)
        self.assertEqual(output, (UNWIND / "offline.log").read_text(encoding='utf-8'))
        self.assertIn("lsda 49 corruptions rejected", output)
        self.assertIn("fde 63 corruptions rejected", output)

    def test_model_and_controls(self):
        output = subprocess.check_output([sys.executable, "-B", str(PACKET / "routes.py")], cwd=ROOT, text=True)
        self.assertEqual(output, (PACKET / "routes.log").read_text(encoding='utf-8'))
        self.assertEqual(output.count(" detected\n"), 6)

    def test_closed_with_permits_and_full_do_not_end_iteration(self):
        rows = (PACKET / "cases.tsv").read_text(encoding='utf-8').splitlines()
        self.assertEqual(len(rows), 190)
        self.assertEqual(len(set(rows)), 190)
        for form in ("ring", "wrapped", "tree"):
            for traced in ("true", "false"):
                head = f"{form}\t023416\t{traced}\t"
                self.assertIn(head + "*\t1,3,5", rows)
                self.assertIn(head + "2\t-", rows)
                self.assertIn(head + "6\t-", rows)
                self.assertIn(head + "5\t5", rows)

    def test_all_evidence_is_pinned_once(self):
        for packet in (PACKET, UNWIND):
            evidence = (p for p in packet.iterdir() if p.is_file() and p.name != "MANIFEST.sha256")
            expected = sorted(evidence, key=lambda p: p.name)
            rows = (packet / "MANIFEST.sha256").read_text(encoding='utf-8').splitlines()
            self.assertEqual(rows, [f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(ROOT).as_posix()}"
                                    for p in expected])


if __name__ == "__main__":
    unittest.main()
