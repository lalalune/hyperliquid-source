"""Recorded comparison for the node 115 borrowLendUserState reply builder 0x2f0eeb0."""
from pathlib import Path
import subprocess
import sys
import unittest

from replaced_rows import packet_rows

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry  # noqa: E402

PACKET = ROOT / "research/work-items/RE-012-i3921-borrow-lend-reply-2f0eeb0"


class BorrowLendReplyTest(unittest.TestCase):
    def test_recorded_body_and_negative_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("9 negative controls rejected", run.stdout)
        self.assertIn("PASS: 1 FDEs, 478 B compared, 459 raw-equal, 20 relocation bytes, 0 other differences", run.stdout)
        self.assertIn("symbol 0x369d2c0 ", run.stdout)

    def test_registered_window(self):
        rows = [r for r in load_registry(ROOT)["windows"] if r.get("target") == "node115"
                and r["start"] < 0x2F0F08E and r["end"] > 0x2F0EEB0]
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]["start"], rows[0]["end"], rows[0]["component"]), (0x2F0EEB0, 0x2F0F08E, "info-api"))
        own, = packet_rows(ROOT, rows, PACKET.name)
        self.assertEqual(own["evidence"], str((PACKET / "records.json").relative_to(ROOT)))


if __name__ == "__main__":
    unittest.main()
