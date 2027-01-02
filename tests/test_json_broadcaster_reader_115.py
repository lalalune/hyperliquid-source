import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-005-node115-json-broadcaster-reader'


class JsonBroadcasterReader(unittest.TestCase):
    def test_recorded_comparison(self):
        if not (ROOT / 'artifacts/node/115/hl-node').exists():
            self.skipTest('node 115 artifact not fetched')
        out = subprocess.run([sys.executable, '-B', str(PACKET / 'verify.py')], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertIn('0x3c13190 910 B, non-relocation 838/838', out.stdout)
        self.assertIn('PASS 1 windows, 910 B', out.stdout)

    def test_manifest(self):
        for line in (PACKET / 'MANIFEST.sha256').read_text(encoding='utf-8').splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == '__main__':
    unittest.main()
