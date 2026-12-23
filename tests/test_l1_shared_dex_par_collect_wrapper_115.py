import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-dex-par-collect-wrapper"


class DexParCollectWrapperTest(unittest.TestCase):
    @unittest.skipUnless(shutil.which("cargo") and (ROOT / "artifacts/node/115/hl-node").exists(),
                         "needs cargo +1.95.0 and the #115 artifact")
    def test_rebuild_matches(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT, capture_output=True,
                             text=True, timeout=1800)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertIn("OK: 1 windows, 94 bytes", out.stdout)
        self.assertIn("call field +81 -> 2d55d30", out.stdout)


if __name__ == "__main__":
    unittest.main()
