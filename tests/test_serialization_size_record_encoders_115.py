import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-005-node115-serialization-size-record-encoders'
TARGET = ROOT / 'artifacts/node/115/hl-node'


class SizeRecordEncoders115(unittest.TestCase):
    def test_records_shape(self):
        rec = json.loads((PACKET / 'records.json').read_text())
        self.assertEqual((rec['total']['windows'], rec['total']['bytes'], rec['total']['relocations']), (3, 905, 18))
        self.assertEqual([r['start'] for r in rec['records']], [0x5b3e300, 0x58290f0, 0x5b569b0])
        self.assertEqual((PACKET / 'bodies.bin').stat().st_size, 905)
        for r in rec['records']:
            self.assertEqual(sorted(c['offset'] for c in r['calls'] + r['panic_operands']),
                             [x['offset'] for x in r['relocations']])

    @unittest.skipUnless(TARGET.exists(), 'target binary not present')
    def test_check(self):
        out = subprocess.run([sys.executable, '-B', str(PACKET / 'rebuild.py'), '--check'],
                             capture_output=True, text=True, check=True).stdout
        self.assertIn('CHECK OK: 3 windows, 905 B relocation-qualified', out)


if __name__ == '__main__':
    unittest.main()
