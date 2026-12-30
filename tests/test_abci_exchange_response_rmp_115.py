import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-009-node115-abci-exchange-response-rmp'


class AbciExchangeResponseRmp(unittest.TestCase):
    def test_recorded_comparison(self):
        if not (ROOT / 'artifacts/node/115/hl-node').exists():
            self.skipTest('node 115 artifact not fetched')
        out = subprocess.run([sys.executable, '-B', str(PACKET / 'verify.py')], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertIn('0x59229a0 547 B, non-relocation 475/475', out.stdout)
        self.assertIn('0x5922bd0 1267 B, non-relocation 1203/1203', out.stdout)
        self.assertIn('PASS 2 windows, 1814 B', out.stdout)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-node115-abci-exchange-response-rmp/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'build.sh', 'control.log', 'diag.py', 'diagnostic.log', 'driver.rs', 'harness/Cargo.lock', 'harness/Cargo.toml', 'offline.log', 'records.json', 'targets.json', 'verify.py'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == '__main__':
    unittest.main()
