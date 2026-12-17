"""RE-004 issue 3913: replay the owned-Vec fee rmp-serde serializer packet (four windows, 2546 B)."""
import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-004-node115-fee-owned-vec-rmp-2'


class FeeOwnedVecRmp2Tests(unittest.TestCase):
    def test_manifest(self):
        rows = [line.split() for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines() if line.strip()]
        self.assertGreaterEqual(len(rows), 9)
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_replay(self):
        out = subprocess.run([sys.executable, str(PACKET / 'verify.py')], cwd=ROOT,
                             capture_output=True, text=True, check=True).stdout
        self.assertIn('4 window(s), 2546 bytes relocation-qualified', out)
        for n in (863, 477, 640, 566):
            self.assertIn(str(n) + ' one-bit corruptions rejected', out)
        self.assertEqual(out.count('not credited (rule h)'), 8)


if __name__ == '__main__':
    unittest.main()
