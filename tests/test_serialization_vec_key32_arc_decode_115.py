import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-005-node115-serialization-vec-key32-arc-decode'
TARGET = ROOT / 'artifacts/node/115/hl-node'


class SerializationVecKey32ArcDecode115Test(unittest.TestCase):
    def run_packet(self, mode):
        return subprocess.run(
            [sys.executable, '-B', str(PACKET / 'rebuild.py'), mode],
            capture_output=True, text=True, check=True,
        ).stdout

    def test_manifest_and_records_shape(self):
        mf = PACKET / 'MANIFEST.sha256'
        self.assertTrue(mf.is_file())
        for line in mf.read_text().splitlines():
            if not line.strip():
                continue
            digest, rel = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)
        rec = json.loads((PACKET / 'records.json').read_text())
        self.assertEqual((rec['total']['windows'], rec['total']['bytes'], rec['total']['relocations']), (1, 605, 13))
        self.assertEqual(rec['records'][0]['start'], 0x232dd30)
        self.assertEqual((PACKET / 'bodies.bin').stat().st_size, 605)

    @unittest.skipUnless(TARGET.exists(), 'target binary not present')
    def test_check(self):
        self.assertIn('CHECK OK: 1 window, 605 B relocation-qualified', self.run_packet('--check'))

    @unittest.skipUnless(TARGET.exists(), 'target binary not present')
    def test_negative_controls(self):
        out = self.run_packet('--negatives')
        self.assertEqual(out.count('NEGATIVE '), 3)
        self.assertIn('corrupted body rejected', out)


if __name__ == '__main__':
    unittest.main()
