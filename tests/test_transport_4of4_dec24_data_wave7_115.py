"""Offline checks of RE-006-node115-transport-4of4-dec24-data-wave7."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-006-node115-transport-4of4-dec24-data-wave7'


class Data(unittest.TestCase):
    def test_manifest_covers_the_packet(self):
        rows = [line.split('  ', 1) for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines()]
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        files = {str(p.relative_to(PACKET)) for p in PACKET.rglob('*') if p.is_file() and '__pycache__' not in p.parts}
        self.assertEqual({name for _, name in rows}, files - {'MANIFEST.sha256'})
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-006-node115-transport-4of4-dec24-data-wave7/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'compiled.bin', 'harness/local-semaphore/Cargo.lock', 'harness/local-semaphore/Cargo.toml', 'harness/local-semaphore/src/lib.rs', 'harness/local-semaphore/src/main.rs', 'offline.log', 'records.json', 'verify.py'])

    def test_lock_files_name_no_registry(self):
        for lock in PACKET.rglob('Cargo.lock'):
            self.assertNotIn('registry+', lock.read_text(), lock)

    def test_the_shard_and_its_evidence_are_registered(self):
        registry = json.loads((ROOT / 'research/data-windows.json').read_text())
        self.assertIn('research/data-windows/fp-transport-4of4-dec24-data-wave7.json', registry['shards'])
        for name in ('compiled.bin', 'records.json'):
            digest = hashlib.sha256((PACKET / name).read_bytes()).hexdigest()
            self.assertEqual(registry['evidence_sha256'][str((PACKET / name).relative_to(ROOT))], digest)

    @unittest.skipUnless((ROOT / 'artifacts/node/115/hl-node').exists(), 'node #115 binary required')
    def test_items_equal_the_node_and_controls_are_rejected(self):
        self.assertEqual(len(json.loads((PACKET / 'records.json').read_text())), 3)
        run = subprocess.run([sys.executable, '-B', PACKET / 'verify.py', '--self-test'], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout.count('control rejected:'), 9)


if __name__ == '__main__':
    unittest.main()
