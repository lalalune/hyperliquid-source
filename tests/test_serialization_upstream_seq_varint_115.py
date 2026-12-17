import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-005-node115-serialization-upstream-seq-varint'
TARGET = ROOT / 'artifacts/node/115/hl-node'


class UpstreamSeqVarint115(unittest.TestCase):
    def test_records_shape(self):
        rec = json.loads((PACKET / 'records.json').read_text())
        self.assertEqual((rec['total']['windows'], rec['total']['bytes'], rec['total']['relocations']), (5, 1810, 16))
        self.assertEqual([r['start'] for r in rec['records']], [0x2935ae0, 0x5659e00, 0x2935c50, 0x5826990, 0x5b56d20])
        self.assertEqual((PACKET / 'bodies.bin').stat().st_size, 1810)
        for r in rec['records']:
            self.assertEqual([d['offset'] for d in r['destinations']], [x['offset'] for x in r['relocations']])

    def test_lock_has_no_registry_source(self):
        self.assertNotIn('source =', (PACKET / 'harness/Cargo.lock').read_text())

    @unittest.skipUnless(TARGET.exists(), 'target binary not present')
    def test_check(self):
        out = subprocess.run([sys.executable, '-B', str(PACKET / 'rebuild.py'), '--check'],
                             capture_output=True, text=True, check=True).stdout
        self.assertIn('CHECK OK: 5 windows, 1810 B relocation-qualified', out)


if __name__ == '__main__':
    unittest.main()
