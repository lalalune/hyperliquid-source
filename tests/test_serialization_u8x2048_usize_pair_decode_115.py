import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-005-node115-serialization-u8x2048-usize-pair-decode'
TARGET = ROOT / 'artifacts/node/115/hl-node'


class U8x2048UsizePairDecode115(unittest.TestCase):
    def test_records_shape(self):
        rec = json.loads((PACKET / 'records.json').read_text())
        self.assertEqual(rec['total'], dict(windows=1, bytes=320, raw_equal_bytes=320))
        self.assertEqual((PACKET / 'bodies.bin').stat().st_size, 320)
        (r,) = rec['records']
        self.assertEqual((r['start'], r['end']), (0x5968840, 0x5968980))
        self.assertEqual([c['callee'] for c in r['calls']], ['0x5821340', '0x5821340', '0x58214b0', '0x64df508'])

    @unittest.skipUnless(TARGET.exists(), 'target binary not present')
    def test_check(self):
        out = subprocess.run([sys.executable, '-B', str(PACKET / 'rebuild.py'), '--check'],
                             capture_output=True, text=True, check=True).stdout
        self.assertIn('CHECK OK: 1 windows, 320/320 B raw-equal', out)


if __name__ == '__main__':
    unittest.main()
