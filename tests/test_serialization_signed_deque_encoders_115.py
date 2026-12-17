import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-005-node115-serialization-signed-deque-encoders'
TARGET = ROOT / 'artifacts/node/115/hl-node'


class SignedDequeEncoders115(unittest.TestCase):
    def run_packet(self, mode):
        return subprocess.run([sys.executable, '-B', str(PACKET / 'rebuild.py'), mode],
                              capture_output=True, text=True, check=True).stdout

    def test_records_shape(self):
        rec = json.loads((PACKET / 'records.json').read_text())
        self.assertEqual((rec['total']['windows'], rec['total']['bytes'], rec['total']['relocations']), (6, 2678, 20))
        self.assertEqual([r['start'] for r in rec['records']],
                         [0x5827930, 0x5827ae0, 0x5827110, 0x5827760, 0x24e84c0, 0x24e8690])
        self.assertEqual((PACKET / 'bodies.bin').stat().st_size, 2678)
        for r in rec['records']:
            self.assertEqual(sorted(c['offset'] for c in r['calls'] + r['panic_operands']),
                             [x['offset'] for x in r['relocations']])

    @unittest.skipUnless(TARGET.exists(), 'target binary not present')
    def test_check(self):
        self.assertIn('CHECK OK: 6 windows, 2678 B relocation-qualified', self.run_packet('--check'))

    @unittest.skipUnless(TARGET.exists(), 'target binary not present')
    def test_negative_controls(self):
        out = self.run_packet('--negatives')
        self.assertEqual(out.count('NEGATIVE '), 9)
        self.assertIn('corrupted body rejected', out)


if __name__ == '__main__':
    unittest.main()
