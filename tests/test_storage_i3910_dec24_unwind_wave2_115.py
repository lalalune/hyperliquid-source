"""Offline checks of RE-009-i3910-storage-dec24-unwind-wave2."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-009-i3910-storage-dec24-unwind-wave2'


class StorageI3910UnwindWave2(unittest.TestCase):
    def test_manifest_covers_the_packet(self):
        rows = [line.split('  ', 1) for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines()]
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        files = {str(p.relative_to(PACKET)) for p in PACKET.rglob('*') if p.is_file() and '__pycache__' not in p.parts}
        self.assertEqual({name for _, name in rows}, files - {'MANIFEST.sha256'})
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-i3910-storage-dec24-unwind-wave2/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'harness/blake3/Cargo.toml', 'harness/blake3/build.rs', 'harness/deps/Cargo.lock', 'harness/deps/Cargo.toml', 'harness/deps/src/main.rs', 'harness/snapshot/Cargo.lock', 'harness/snapshot/Cargo.toml', 'harness/snapshot/db-router/Cargo.toml', 'harness/snapshot/dir-lifetime/Cargo.toml', 'offline.log', 'records.json', 'results.tsv', 'sources.py', 'verify.py'])

    def test_lock_files_name_no_registry(self):
        for name in ('deps', 'snapshot'):
            self.assertNotIn('registry+', (PACKET / f'harness/{name}/Cargo.lock').read_text())

    @unittest.skipUnless((ROOT / 'artifacts/node/115/hl-node').exists(), 'node #115 binary required')
    def test_records_equal_the_node_and_controls_are_rejected(self):
        rows = json.loads((PACKET / 'records.json').read_text())
        self.assertEqual([r['start'] for r in rows], ['0x38c2e00', '0x3d4c440'])
        run = subprocess.run([sys.executable, '-B', PACKET / 'verify.py', '--self-test'], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout.count('control rejected:'), 10)


if __name__ == '__main__':
    unittest.main()
