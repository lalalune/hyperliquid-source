"""Recheck the node #115 deploy-action name visitor and map constructors."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKT = ROOT / "research/work-items/RE-008-node115-deploy-action-content"


class DeployActionContent(unittest.TestCase):
    def test_saved_bodies_and_flip_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PKT / "census.py"), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("verified 9 windows 8744 bytes", run.stdout)

    def test_name_visitors(self):
        rows = {w["start"]: w for w in json.loads((PKT / "census.json").read_text())["windows"]}
        for start, size, record in ((0x2BA4330, 2802, "Hip3DeployAction"), (0x444E060, 2802, "Hip3DeployAction")):
            self.assertEqual(rows[start]["end"] - rows[start]["start"], size)
            self.assertIn(record, rows[start]["symbol"])


if __name__ == "__main__":
    unittest.main()
