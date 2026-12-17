import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-005-node115-serialization-key32-arc-vec-decode'
TARGET = ROOT / 'artifacts/node/115/hl-node'


class Key32ArcVecDecode115(unittest.TestCase):
    def test_records_shape(self):
        rec = json.loads((PACKET / 'records.json').read_text())['records'][0]
        self.assertEqual((rec['start'], rec['end']), (0x2e37230, 0x2e37358))
        self.assertEqual((rec['equal_non_relocation_bytes'], rec['non_relocation_bytes']), (268, 268))
        self.assertEqual([f['target_field_destination'] for f in rec['relocations']],
                         ['0x2cd7ca0', '0x232b1b0', '0x232bd60', '0x64df480', '0x64df490', '0x64df4a0', '0x63f0a50'])
        self.assertEqual((PACKET / 'bodies.bin').stat().st_size, 296)

    @unittest.skipUnless(TARGET.exists(), 'target binary not present')
    def test_check(self):
        out = subprocess.run([sys.executable, str(PACKET / 'rebuild.py'), '--check'],
                             capture_output=True, text=True, check=True).stdout
        self.assertIn('CHECK OK: 0x2e37230..0x2e37358 296 B, 268 raw-equal, 268/268 non-relocation bytes equal', out)


if __name__ == '__main__':
    unittest.main()
