import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-011-node115-alloy-signed-clone'


class AlloySignedClone(unittest.TestCase):
    def test_recorded_comparison(self):
        if not (ROOT / 'artifacts/node/115/hl-node').exists():
            self.skipTest('node #115 artifact not fetched')
        out = subprocess.run([sys.executable, '-B', str(PACKET / 'verify.py')], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        for line in ('0x2330450 997 B', '0x2330840 751 B', '0x2330b30 703 B', '0x2330df0 621 B'):
            self.assertIn(line, out.stdout)
        self.assertIn('PASS 4 windows, 3072 B', out.stdout)

    def test_manifest(self):
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'offline.log', 'records.json', 'targets.json', 'verify.py'])
        import hashlib
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == '__main__':
    unittest.main()
