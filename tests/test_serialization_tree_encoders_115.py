import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-005-node115-serialization-tree-encoders'
TARGET = ROOT / 'artifacts/node/115/hl-node'


class TreeEncoders115(unittest.TestCase):
    def run_packet(self, mode):
        return subprocess.run([sys.executable, '-B', str(PACKET / 'rebuild.py'), mode],
                              capture_output=True, text=True, check=True).stdout

    def test_records_shape(self):
        rec = json.loads((PACKET / 'records.json').read_text())
        self.assertEqual((rec['total']['windows'], rec['total']['bytes'], rec['total']['relocations']), (9, 7852, 61))
        self.assertEqual([r['start'] for r in rec['records']],
                         [0x51ffaa0, 0x5200b30, 0x5201840, 0x5201150, 0x51ff060, 0x51ff410, 0x2455520, 0x2455870, 0x2455c00])
        self.assertEqual((PACKET / 'bodies.bin').stat().st_size, 7852)
        for r in rec['records']:
            self.assertEqual(sorted(c['offset'] for c in r['calls'] + r['panic_operands']),
                             [x['offset'] for x in r['relocations']])

    @unittest.skipUnless(TARGET.exists(), 'target binary not present')
    def test_check(self):
        self.assertIn('CHECK OK: 9 windows, 7852 B relocation-qualified', self.run_packet('--check'))

    @unittest.skipUnless(TARGET.exists(), 'target binary not present')
    def test_negative_controls(self):
        out = self.run_packet('--negatives')
        self.assertEqual(out.count('NEGATIVE '), 12)
        self.assertIn('corrupted body rejected', out)


if __name__ == '__main__':
    unittest.main()
