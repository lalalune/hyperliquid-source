"""Runs the static check of RE-011-i3922-get-logs-filter-members."""
import pathlib
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-i3922-get-logs-filter-members"


class FilterMembers(unittest.TestCase):
    def test_target_and_log(self):
        if not (ROOT / "artifacts/node/115/hl-node").is_file():
            self.skipTest("needs the #115 artifact")
        run = subprocess.run([sys.executable, "-B", PACKET / "verify.py"], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout, (PACKET / "offline.log").read_text())


if __name__ == "__main__":
    unittest.main()
