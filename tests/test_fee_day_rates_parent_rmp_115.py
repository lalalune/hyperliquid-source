"""RE-004 issue 3913: replay the fee-rate struct r, b, t, s rmp-serde serializer packet, one 739 B window."""
import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-004-node115-fee-day-rates-parent-rmp'


class FeeDayRatesParentRmpTests(unittest.TestCase):
    def test_manifest(self):
        rows = [line.split() for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines() if line.strip()]
        self.assertGreaterEqual(len(rows), 8)
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_replay(self):
        out = subprocess.run([sys.executable, str(PACKET / 'verify.py')], cwd=ROOT,
                             capture_output=True, text=True, check=True).stdout
        self.assertIn('1 window(s), 739 bytes relocation-qualified', out)
        self.assertEqual(out.count('739 one-bit corruptions rejected'), 1)
        self.assertIn('twin not credited', out)


if __name__ == '__main__':
    unittest.main()
