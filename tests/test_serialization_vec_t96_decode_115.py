import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-005-node115-serialization-vec-t96-decode'
TARGET = ROOT / 'artifacts/node/115/hl-node'
WINDOWS = [0x232be90, 0x232c5f0, 0x232d270, 0x5825bb0, 0x5825e60, 0x5826110]


class VecT96Decode115(unittest.TestCase):
    def test_records_shape(self):
        rec = json.loads((PACKET / 'records.json').read_text())
        self.assertEqual([r['start'] for r in rec['records']], WINDOWS)
        self.assertEqual(rec['same_shape_fdes'], [hex(v) for v in WINDOWS])
        self.assertEqual(rec['total']['bytes'], 4122)
        self.assertEqual(rec['total']['equal_non_relocation_bytes'], rec['total']['non_relocation_bytes'])
        self.assertEqual((PACKET / 'bodies.bin').stat().st_size, 687)

    @unittest.skipUnless(TARGET.exists(), 'target binary not present')
    def test_check(self):
        out = subprocess.run([sys.executable, str(PACKET / 'rebuild.py'), '--check'],
                             capture_output=True, text=True, check=True).stdout
        self.assertIn('CHECK OK: 6 windows, 4122 B, 3906/3906 non-relocation bytes equal', out)


if __name__ == '__main__':
    unittest.main()
