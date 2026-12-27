"""Offline checks of RE-009-i3910-storage-dec24-unwind-wave3."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-009-i3910-storage-dec24-unwind-wave3'


class StorageI3910UnwindWave3(unittest.TestCase):
    def test_manifest_covers_the_packet(self):
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'harness/core-hub/Cargo.lock', 'harness/core-hub/Cargo.toml', 'harness/evm-open/Cargo.lock', 'harness/evm-open/Cargo.toml', 'offline.log', 'records.json', 'results.tsv', 'verify.py'])
        rows = [line.split('  ', 1) for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines()]
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        files = {str(p.relative_to(PACKET)) for p in PACKET.rglob('*') if p.is_file() and '__pycache__' not in p.parts}
        self.assertEqual({name for _, name in rows}, files - {'MANIFEST.sha256'})

    def test_lock_files_name_no_registry(self):
        for name in ('evm-open', 'core-hub'):
            self.assertNotIn('registry+', (PACKET / f'harness/{name}/Cargo.lock').read_text())

    @unittest.skipUnless((ROOT / 'artifacts/node/115/hl-node').exists(), 'node #115 binary required')
    def test_records_equal_the_node_and_controls_are_rejected(self):
        rows = json.loads((PACKET / 'records.json').read_text())
        self.assertEqual([r['start'] for r in rows], ['0x29b0880', '0x4524660', '0x4e33ef0'])
        run = subprocess.run([sys.executable, '-B', PACKET / 'verify.py', '--self-test'], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout.count('control rejected:'), 10)


if __name__ == '__main__':
    unittest.main()
