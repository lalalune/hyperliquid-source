import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-votes-quorum-5373ab0"


class VotesQuorum5373ab0Test(unittest.TestCase):
    @unittest.skipUnless(shutil.which("cargo") and (ROOT / "artifacts/node/115/hl-node").exists(),
                         "needs cargo +1.95.0 and the #115 artifact")
    def test_rebuild_matches(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT, capture_output=True,
                             text=True, timeout=1800)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertIn("OK: 1 windows, 900 bytes", out.stdout)
        self.assertIn("equal outside them 832", out.stdout)
        self.assertIn("call field +811 -> 36e3320", out.stdout)


if __name__ == "__main__":
    unittest.main()
