"""Offline checks of RE-009-node115-storage-4of4-dec24-pointer-tables."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
WI = ROOT / 'research/work-items'
PACKET = WI / 'RE-009-node115-storage-4of4-dec24-pointer-tables'


class PointerTables(unittest.TestCase):
    def test_manifest_covers_the_packet(self):
        rows = [line.split('  ', 1) for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines()]
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        files = {str(p.relative_to(PACKET)) for p in PACKET.rglob('*') if p.is_file() and '__pycache__' not in p.parts}
        self.assertEqual({name for _, name in rows}, files - {'MANIFEST.sha256'})
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-node115-storage-4of4-dec24-pointer-tables/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'offline.log', 'records.json', 'verify.py'])

    def test_lock_files_name_no_registry(self):
        for crate in ('RE-009-node115-storage-4of4-dec24-data-wave2/harness/db-shard-guards',
                      'RE-009-i3910-small-data-items/harness/shard-router',
                      'RE-009-node115-storage-4of4-dec24-unwind-wave2/harness/frames'):
            self.assertNotIn('registry+', (WI / crate / 'Cargo.lock').read_text(), crate)

    def test_tables_are_the_unregistered_addresses_of_the_ledger(self):
        rows = json.loads((PACKET / 'records.json').read_text())
        listed = (WI / 'RE-009-node115-storage-4of4-dec24-identity-ledger/unregistered.txt').read_text().split()
        self.assertEqual([r['address'] for r in rows], listed)
        self.assertEqual([len(r['entries']) for r in rows], [3, 29, 5, 29])
        self.assertEqual(rows[1]['entries'], rows[3]['entries'])

    @unittest.skipUnless((ROOT / 'artifacts/node/115/hl-node').exists(), 'node #115 binary required')
    def test_records_equal_the_node_and_controls_are_rejected(self):
        run = subprocess.run([sys.executable, '-B', PACKET / 'verify.py', '--self-test'], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout.count('control rejected:'), 13)


if __name__ == '__main__':
    unittest.main()
