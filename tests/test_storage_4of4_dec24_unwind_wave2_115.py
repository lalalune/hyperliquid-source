"""Offline checks of RE-009-node115-storage-4of4-dec24-unwind-wave2."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-009-node115-storage-4of4-dec24-unwind-wave2'


class StorageUnwindWave2(unittest.TestCase):
    def test_manifest_covers_the_packet(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-node115-storage-4of4-dec24-unwind-wave2/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'harness/archive/Cargo.lock', 'harness/archive/Cargo.toml', 'harness/frames/Cargo.lock', 'harness/frames/Cargo.toml', 'harness/frames/src/main.rs', 'harness/hub-owner/Cargo.lock', 'harness/join-error/Cargo.lock', 'harness/join-error/Cargo.toml', 'harness/keys/Cargo.lock', 'harness/keys/Cargo.toml', 'harness/logic/Cargo.lock', 'harness/logic/Cargo.toml', 'harness/logic/app/Cargo.toml', 'harness/logic/base_crate/Cargo.toml', 'harness/logic/logic/Cargo.toml', 'harness/prefix/Cargo.lock', 'harness/prefix/Cargo.toml', 'harness/tables/Cargo.lock', 'harness/tables/Cargo.toml', 'harness/tables/src/main.rs', 'offline.log', 'records.json', 'results.tsv', 'verify.py'])
        rows = [line.split('  ', 1) for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines()]
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        files = {str(p.relative_to(PACKET)) for p in PACKET.rglob('*') if p.is_file() and '__pycache__' not in p.parts}
        self.assertEqual({name for _, name in rows}, files - {'MANIFEST.sha256'})

    def test_lock_files_name_no_registry(self):
        locks = list(PACKET.rglob('Cargo.lock'))
        self.assertTrue(locks)
        for lock in locks:
            self.assertNotIn('registry+', lock.read_text(), lock)

    @unittest.skipUnless((ROOT / 'artifacts/node/115/hl-node').exists(), 'node #115 binary required')
    def test_records_equal_the_node_and_controls_are_rejected(self):
        self.assertEqual(len(json.loads((PACKET / 'records.json').read_text())), 21)
        run = subprocess.run([sys.executable, '-B', PACKET / 'verify.py', '--self-test'], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout.count('control rejected:'), 10)


if __name__ == '__main__':
    unittest.main()
