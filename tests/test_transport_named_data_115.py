"""Offline checks of RE-012-node115-transport-named-data."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-012-node115-transport-named-data'
SHARD = 'research/data-windows/transport-named-data.json'


class NamedData(unittest.TestCase):
    def test_manifest_covers_the_packet(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-transport-named-data/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'compiled.bin', 'harness/lz4-locations/Cargo.lock', 'harness/lz4-locations/Cargo.toml', 'harness/lz4-locations/main.rs', 'harnesses.py', 'named.py', 'offline.log', 'owners.py', 'records.json', 'verify.py'])
        rows = [line.split('  ', 1) for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines()]
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        files = {str(p.relative_to(PACKET)) for p in PACKET.rglob('*') if p.is_file() and '__pycache__' not in p.parts}
        self.assertEqual({name for _, name in rows}, files - {'MANIFEST.sha256'})

    def test_own_lock_files_name_no_registry(self):
        for lock in PACKET.rglob('Cargo.lock'):
            self.assertNotIn('registry+', lock.read_text(), lock)

    def test_the_shard_and_its_evidence_are_registered(self):
        registry = json.loads((ROOT / 'research/data-windows.json').read_text())
        self.assertIn(SHARD, registry['shards'])
        for name in ('compiled.bin', 'records.json'):
            digest = hashlib.sha256((PACKET / name).read_bytes()).hexdigest()
            self.assertEqual(registry['evidence_sha256'][str((PACKET / name).relative_to(ROOT))], digest)

    def test_pointers_read_from_the_node_are_marked(self):
        rows = json.loads((PACKET / 'records.json').read_text())
        for row in rows:
            self.assertEqual(len(row['basis']), len(row['relocations']))
            self.assertLessEqual(set(row['basis']), {'compiled', 'target'})
        text = (PACKET / 'README.md').read_text()
        for row in rows:
            for slot, basis in zip(row['relocations'], row['basis']):
                if basis == 'target':
                    self.assertIn(f"`{row['address'] + slot['offset']:#x}`", text)

    @unittest.skipUnless((ROOT / 'artifacts/node/115/hl-node').exists(), 'node #115 binary required')
    def test_items_equal_the_node_and_controls_are_rejected(self):
        run = subprocess.run([sys.executable, '-B', PACKET / 'verify.py', '--self-test'], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout.count('control rejected:'), 12)


if __name__ == '__main__':
    unittest.main()
