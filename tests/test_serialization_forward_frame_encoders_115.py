import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-005-node115-serialization-forward-frame-encoders'
TARGET = ROOT / 'artifacts/node/115/hl-node'


class SerializationForwardFrameEncodersTest(unittest.TestCase):
    def run_packet(self, mode):
        return subprocess.run(
            [sys.executable, '-B', str(PACKET / 'rebuild.py'), mode],
            capture_output=True, text=True, check=True,
        ).stdout

    def test_manifest_and_records_shape(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-005-node115-serialization-forward-frame-encoders/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'harness/body9_size.rs', 'harness/forward_size.rs', 'harness/forward_vec.rs', 'harness/lib_size.rs', 'harness/lib_vec.rs', 'harness/negatives.rs', 'offline.log', 'rebuild.py', 'records.json'])
        mf = PACKET / 'MANIFEST.sha256'
        self.assertTrue(mf.is_file())
        for line in mf.read_text().splitlines():
            if not line.strip():
                continue
            digest, rel = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)
        rec = json.loads((PACKET / 'records.json').read_text())
        self.assertEqual((rec['total']['windows'], rec['total']['bytes'], rec['total']['relocations']), (3, 4632, 100))
        self.assertEqual([r['start'] for r in rec['records']], [0x581ec90, 0x581f160, 0x581dc30])
        self.assertTrue(all(r['attribution'] == 'first-party' for r in rec['records']))
        self.assertEqual((PACKET / 'bodies.bin').stat().st_size, 4632)

    @unittest.skipUnless(TARGET.exists(), 'target binary not present')
    def test_check(self):
        self.assertIn('CHECK OK: 3 windows, 4632 B relocation-qualified', self.run_packet('--check'))

    @unittest.skipUnless(TARGET.exists(), 'target binary not present')
    def test_negative_controls(self):
        out = self.run_packet('--negatives')
        self.assertEqual(out.count('NEGATIVE '), 5)
        self.assertIn('corrupted body rejected', out)


if __name__ == '__main__':
    unittest.main()
