import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-node115-vecdeque-entry-size-encode"


class VecDequeEntrySizeEncode115(unittest.TestCase):
    @unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").is_file(), "node 115 artifact not fetched")
    def test_verify_reproduces_records(self):
        r = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr[-2000:])
        self.assertIn("PASS 2 windows, 620 B", r.stdout)
        self.assertIn("non-reloc 324/324", r.stdout)
        self.assertIn("non-reloc 272/272", r.stdout)


if __name__ == "__main__":
    unittest.main()
