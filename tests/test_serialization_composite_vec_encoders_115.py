import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-005-node115-serialization-composite-vec-encoders'
TARGET = ROOT / 'artifacts/node/115/hl-node'


class CompositeVecEncoders115(unittest.TestCase):
    def test_records_shape(self):
        rec = json.loads((PACKET / 'records.json').read_text())
        self.assertEqual((rec['total']['windows'], rec['total']['bytes'], rec['total']['relocations']), (3, 659, 14))
        self.assertEqual([r['start'] for r in rec['records']], [0x5b56bf0, 0x5ab7ba0, 0x582bf00])
        self.assertEqual((PACKET / 'bodies.bin').stat().st_size, 659)
        for r in rec['records']:
            self.assertEqual([c['offset'] for c in r['calls']], [x['offset'] for x in r['relocations']])

    @unittest.skipUnless(TARGET.exists(), 'target binary not present')
    def test_check(self):
        out = subprocess.run([sys.executable, '-B', str(PACKET / 'rebuild.py'), '--check'],
                             capture_output=True, text=True, check=True).stdout
        self.assertIn('CHECK OK: 3 windows, 659 B relocation-qualified', out)


if __name__ == '__main__':
    unittest.main()
