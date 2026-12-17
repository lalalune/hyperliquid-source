import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-005-node115-serialization-newtype-u8x32-decode'
TARGET = ROOT / 'artifacts/node/115/hl-node'


class NewtypeU8x32Decode115(unittest.TestCase):
    def test_records_shape(self):
        rec = json.loads((PACKET / 'records.json').read_text())
        self.assertEqual(rec['total'], dict(windows=4, bytes=460, raw_equal_bytes=460))
        self.assertEqual([r['start'] for r in rec['records']], [0x2941350, 0x2e4c0d0, 0x4e182e0, 0x5434b30])
        self.assertEqual([r['callee'] for r in rec['records']], ['0x2cd7ca0', '0x2cd7ca0', '0x5821430', '0x5821430'])
        self.assertEqual((PACKET / 'bodies.bin').stat().st_size, 460)

    @unittest.skipUnless(TARGET.exists(), 'target binary not present')
    def test_check(self):
        out = subprocess.run([sys.executable, str(PACKET / 'rebuild.py'), '--check'],
                             capture_output=True, text=True, check=True).stdout
        self.assertIn('CHECK OK: 4 windows, 460/460 B raw-equal', out)


if __name__ == '__main__':
    unittest.main()
