import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-011-node115-evm-transaction-signed-u8'


class TransactionSignedU8(unittest.TestCase):
    def test_recorded_comparison(self):
        if not (ROOT / 'artifacts/node/115/hl-node').exists():
            self.skipTest('node #115 artifact not fetched')
        out = subprocess.run([sys.executable, '-B', str(PACKET / 'verify.py')], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertIn('0x22ebb50 155 B, non-relocation 135/135, 5 relocations', out.stdout)
        self.assertIn('PASS 1 windows, 155 B', out.stdout)

    def test_manifest(self):
        import hashlib
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-node115-evm-transaction-signed-u8/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'offline.log', 'records.json', 'sweep.py', 'targets.json', 'verify.py'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == '__main__':
    unittest.main()
