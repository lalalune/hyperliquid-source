import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-005-node115-serialization-enum-size-encoders'
TARGET = ROOT / 'artifacts/node/115/hl-node'


class SerializationEnumSizeEncodersTest(unittest.TestCase):
    def run_packet(self, mode):
        return subprocess.run(
            [sys.executable, '-B', str(PACKET / 'rebuild.py'), mode],
            capture_output=True, text=True, check=True,
        ).stdout

    def test_manifest_and_records_shape(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-005-node115-serialization-enum-size-encoders/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'harness/enum12.rs', 'harness/enum6_ordered.rs', 'harness/enum6_usize.rs', 'harness/lib_ordered.rs', 'harness/lib_usize.rs', 'harness/negatives.rs', 'offline.log', 'rebuild.py', 'records.json'])
        mf = PACKET / 'MANIFEST.sha256'
        self.assertTrue(mf.is_file())
        for line in mf.read_text().splitlines():
            if not line.strip():
                continue
            digest, rel = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)
        rec = json.loads((PACKET / 'records.json').read_text())
        self.assertEqual((rec['total']['windows'], rec['total']['bytes'], rec['total']['relocations']), (3, 2371, 80))
        self.assertEqual([r['start'] for r in rec['records']], [0x58200f0, 0x2cd6aa0, 0x542cfc0])
        self.assertTrue(all(r['attribution'] == 'first-party' for r in rec['records']))
        self.assertEqual((PACKET / 'bodies.bin').stat().st_size, 2371)

    @unittest.skipUnless(TARGET.exists(), 'target binary not present')
    def test_check(self):
        self.assertIn('CHECK OK: 3 windows, 2371 B relocation-qualified', self.run_packet('--check'))

    @unittest.skipUnless(TARGET.exists(), 'target binary not present')
    def test_negative_controls(self):
        out = self.run_packet('--negatives')
        self.assertEqual(out.count('NEGATIVE '), 5)
        self.assertIn('corrupted body rejected', out)


if __name__ == '__main__':
    unittest.main()
