import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-005-node115-serialization-addr20-u64-decode'
TARGET = ROOT / 'artifacts/node/115/hl-node'


class Addr20U64Decode115(unittest.TestCase):
    def test_records_shape(self):
        rec = json.loads((PACKET / 'records.json').read_text())
        self.assertEqual(rec['total'], dict(windows=1, bytes=228, raw_equal_bytes=228))
        self.assertEqual(rec['same_shape_fdes'], ['0x29356c0'])
        self.assertEqual([c['callee'] for c in rec['records'][0]['calls']], ['0x2cd7d20', '0x2cd7ac0'])
        self.assertEqual((PACKET / 'bodies.bin').stat().st_size, 228)

    @unittest.skipUnless(TARGET.exists(), 'target binary not present')
    def test_check(self):
        out = subprocess.run([sys.executable, str(PACKET / 'rebuild.py'), '--check'],
                             capture_output=True, text=True, check=True).stdout
        self.assertIn('CHECK OK: 1 windows, 228/228 B raw-equal', out)


if __name__ == '__main__':
    unittest.main()
