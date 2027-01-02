"""Offline checks of RE-006-node115-transport-4of4-dec24-greeting-decoder."""
import hashlib
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-006-node115-transport-4of4-dec24-greeting-decoder'


class GreetingDecoder(unittest.TestCase):
    def test_manifest_covers_the_packet(self):
        rows = [line.split('  ', 1) for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines()]
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        files = {str(p.relative_to(PACKET)) for p in sorted(PACKET.rglob('*')) if p.is_file() and '__pycache__' not in p.parts}
        self.assertEqual({name for _, name in rows}, files - {'MANIFEST.sha256'})

    def test_plain_compiler_and_no_registry(self):
        manifest, lock = ((PACKET / 'harness' / name).read_text() for name in ('Cargo.toml', 'Cargo.lock'))
        self.assertNotIn('registry+', lock)
        self.assertNotIn('rustflags', manifest)
        self.assertNotIn('RUSTFLAGS', (PACKET / 'verify.py').read_text())

    @unittest.skipUnless((ROOT / 'artifacts/node/115/hl-node').exists(), 'node #115 binary required')
    def test_records_equal_the_node_and_controls_are_rejected(self):
        run = subprocess.run([sys.executable, '-B', PACKET / 'verify.py', '--self-test'], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout.count('control rejected:'), 14)
        self.assertIn('the four data operands name "TcpId", "BroadcastGroup"', run.stdout)


if __name__ == '__main__':
    unittest.main()
