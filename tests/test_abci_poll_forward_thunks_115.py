import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "research/work-items/RE-002-node115-abci-poll-forward-thunks/thunks.py"


class PollForwardThunks(unittest.TestCase):
    def test_census_and_registration(self):
        if not (ROOT / "artifacts/node/115/hl-node").exists():
            self.skipTest("node #115 artifact not fetched")
        out = subprocess.run([sys.executable, str(SCRIPT), "verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertIn("8 windows, 40 bytes, relocation-qualified, 8 raw-equal bytes", out.stdout)
        self.assertIn("VERIFIED", out.stdout)


if __name__ == "__main__":
    unittest.main()
