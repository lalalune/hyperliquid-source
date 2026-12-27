import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-005-node115-json-broadcaster-reader-2'


class JsonBroadcasterReaderSecond(unittest.TestCase):
    def test_recorded_comparison(self):
        if not (ROOT / 'artifacts/node/115/hl-node').exists():
            self.skipTest('node 115 artifact not fetched')
        out = subprocess.run([sys.executable, '-B', str(PACKET / 'verify.py')], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertIn('0x22ec630 887 B, non-relocation 815/815', out.stdout)
        self.assertIn('PASS 1 windows, 887 B', out.stdout)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-005-node115-json-broadcaster-reader-2/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'build.sh', 'control.log', 'driver.rs', 'offline.log', 'parent.py', 'records.json', 'targets.json', 'verify.py'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == '__main__':
    unittest.main()
