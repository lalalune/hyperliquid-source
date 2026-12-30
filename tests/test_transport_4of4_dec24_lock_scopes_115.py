"""Offline checks of RE-006-node115-transport-4of4-dec24-lock-scopes."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-006-node115-transport-4of4-dec24-lock-scopes'


class LockScopes(unittest.TestCase):
    def test_manifest_covers_the_packet(self):
        rows = [line.split('  ', 1) for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines()]
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        files = {str(p.relative_to(PACKET)) for p in PACKET.rglob('*') if p.is_file() and '__pycache__' not in p.parts}
        self.assertEqual({name for _, name in rows}, files - {'MANIFEST.sha256'})
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-006-node115-transport-4of4-dec24-lock-scopes/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/driver.rs', 'harness/rate/Cargo.toml', 'harness/rate/lib.rs', 'harness/rate/lock_id.rs', 'offline.log', 'placed.bin', 'placement.json', 'records.json', 'results.tsv', 'verify.py'])

    def test_lock_file_names_no_registry(self):
        self.assertNotIn('registry+', (PACKET / 'harness/Cargo.lock').read_text())

    def test_counts_of_the_readme(self):
        rows = json.loads((PACKET / 'placement.json').read_text())
        self.assertEqual(Counter(f['rule'] for r in rows for f in r['fields']),
                         {'neighbour': 311, 'neighbour, by name': 4, 'read': 14})
        self.assertEqual({f['neighbours'] for r in rows for f in r['fields'] if f['rule'] != 'read'}, {32})

    def test_registered_bodies_are_the_placed_ones(self):
        shard = json.loads((ROOT / 'research/byte-windows/serialization-mod-dec24-lock-scopes.json').read_text())
        placed = (PACKET / 'placed.bin').read_bytes()
        self.assertEqual(sum(w['source']['length'] for w in shard['windows']), len(placed))
        for w in shard['windows']:
            body = placed[w['source']['offset']:][:w['source']['length']]
            self.assertEqual(hashlib.sha256(body).hexdigest(), w['target_body_sha256'])

    @unittest.skipUnless((ROOT / 'artifacts/node/115/hl-node').exists(), 'node #115 binary required')
    def test_records_equal_the_node_and_controls_are_rejected(self):
        run = subprocess.run([sys.executable, '-B', PACKET / 'verify.py', '--self-test'], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout.count('control rejected:'), 17)


if __name__ == '__main__':
    unittest.main()
