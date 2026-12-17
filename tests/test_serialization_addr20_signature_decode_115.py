import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-005-node115-serialization-addr20-signature-decode'
TARGET = ROOT / 'artifacts/node/115/hl-node'


class Addr20SignatureDecode115(unittest.TestCase):
    def test_records_shape(self):
        rec = json.loads((PACKET / 'records.json').read_text())
        self.assertEqual(rec['total'], dict(windows=4, bytes=1659, raw_equal_bytes=1659))
        self.assertEqual([r['start'] for r in rec['records']], [0x2455370, 0x24e80f0, 0x29357b0, 0x2935960])
        self.assertEqual((PACKET / 'bodies.bin').stat().st_size, 1659)

    @unittest.skipUnless(TARGET.exists(), 'target binary not present')
    def test_check(self):
        out = subprocess.run([sys.executable, '-B', str(PACKET / 'rebuild.py'), '--check'],
                             capture_output=True, text=True, check=True).stdout
        self.assertIn('CHECK OK: 4 windows, 1659/1659 B raw-equal', out)


if __name__ == '__main__':
    unittest.main()
