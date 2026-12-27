# SPDX-License-Identifier: MIT
"""Replay the two link sends against a read-only node #115 image."""
import hashlib
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-i3926-link-fanout"


class LinkFanout(unittest.TestCase):
    def test_model_and_controls(self):
        output = subprocess.check_output([sys.executable, "-B", str(PACKET / "routes.py")], cwd=ROOT, text=True)
        self.assertEqual(output, (PACKET / "routes.log").read_text())
        self.assertEqual(output.count(" detected\n"), 6)

    def test_closed_with_permits_and_full_do_not_end_iteration(self):
        rows = (PACKET / "cases.tsv").read_text().splitlines()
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
        evidence = (p for p in PACKET.iterdir() if p.is_file() and p.name != "MANIFEST.sha256")
        expected = sorted(evidence, key=lambda p: p.name)
        rows = (PACKET / "MANIFEST.sha256").read_text().splitlines()
        self.assertEqual(rows, [f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(ROOT).as_posix()}"
                                for p in expected])


if __name__ == "__main__":
    unittest.main()
