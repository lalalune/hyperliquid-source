"""Recorded comparison for the node 115 subAccounts reader 0x297acc0 (unmatched same-extent candidate)."""
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry  # noqa: E402

PACKET = ROOT / "research/work-items/RE-012-i3921-user-rows-query-297acc0"


class UserRowsQueryTest(unittest.TestCase):
    def test_recorded_body_and_negative_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("8 negative controls rejected", run.stdout)
        self.assertIn("PASS: 1 FDEs, 455 B compared, 427 raw-equal, 24 relocation bytes, 4 other differences", run.stdout)
        self.assertIn("unmatched same-extent candidate: 4 bytes differ outside relocations at offsets [32, 34, 40, 42]",
                      run.stdout)
        self.assertIn("symbol 0x234e4a0 ", run.stdout)

    def test_registered_window(self):
        rows = [r for r in load_registry(ROOT)["windows"] if r.get("target") == "node115"
                and r["start"] < 0x297AE87 and r["end"] > 0x297ACC0]
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]["start"], rows[0]["end"], rows[0]["component"]), (0x297ACC0, 0x297AE87, "info-api"))
        self.assertIn("unmatched same-extent candidate", rows[0]["label"])
        self.assertEqual(rows[0]["evidence"], str((PACKET / "records.json").relative_to(ROOT)))


if __name__ == "__main__":
    unittest.main()
