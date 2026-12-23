"""Recheck the p06 rayon JobResult drop windows against the captured bytes, with controls."""
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-p06-rayon-jobresult-drop"


class P06RayonJobResultDrop(unittest.TestCase):
    def test_check(self):
        r = subprocess.run([sys.executable, "-B", str(PACKET / "tools/packet.py"), str(PACKET), "--check"],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("check: 4 functions, 951 bytes, 867 raw-equal", r.stdout)
        self.assertIn(", 0 differences outside 21 relocation fields", r.stdout)

    def test_manifest(self):
        r = subprocess.run(["sha256sum", "-c", "--quiet", "MANIFEST.sha256"], cwd=PACKET, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
