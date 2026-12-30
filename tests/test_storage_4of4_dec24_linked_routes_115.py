"""Offline checks of RE-009-node115-storage-4of4-dec24-linked-routes."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-009-node115-storage-4of4-dec24-linked-routes'


class LinkedRoutes(unittest.TestCase):
    def test_manifest_covers_the_packet(self):
        rows = [line.split('  ', 1) for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines()]
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        files = {str(p.relative_to(PACKET)) for p in PACKET.rglob('*') if p.is_file() and '__pycache__' not in p.parts}
        self.assertEqual({name for _, name in rows}, files - {'MANIFEST.sha256'})
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-node115-storage-4of4-dec24-linked-routes/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/app/Cargo.toml', 'harness/app/src/main.rs', 'harness/backend/Cargo.toml', 'harness/base/Cargo.toml', 'harness/base/src/daily_liner.rs', 'harness/base/src/lib.rs', 'harness/base/src/liner.rs', 'harness/calendar/Cargo.toml', 'harness/calendar/lib.rs', 'harness/db/Cargo.toml', 'harness/db/src/db_hub.rs', 'harness/db/src/kinds.rs', 'harness/db/src/lib.rs', 'harness/db/src/release.rs', 'harness/db/src/routes.rs', 'harness/db/src/users.rs', 'harness/release/Cargo.toml', 'harness/release/lib.rs', 'harness/release/users.rs', 'harness/tables/Cargo.toml', 'harness/tables/lib.rs', 'harness/tables/users.rs', 'offline.log', 'records.json', 'verify.py'])

    def test_lock_file_names_no_registry(self):
        self.assertNotIn('registry+', (PACKET / 'harness/Cargo.lock').read_text())

    def test_only_the_listed_fields_are_open(self):
        records = json.loads((PACKET / 'records.json').read_text())
        self.assertEqual((len(records), sum(r['bytes'] for r in records)), (11, 7101))
        equal = ('code', 'data', 'table', 'symbol', 'location', 'cell')
        found = [(r['start'], f['offset']) for r in records for f in r['fields'] if f['class'] not in equal]
        routers = ('0x3d4c7c0', '0x3d4cbe0', '0x3d4d000', '0x57c58d0', '0x57c5cf0', '0x57c6110')
        self.assertEqual(found, [('0x2ddea30', 0x3c), ('0x2ddea30', 0x70), *((a, 0xdc) for a in routers)])

    @unittest.skipUnless((ROOT / 'artifacts/node/115/hl-node').exists(), 'node #115 binary required')
    def test_records_equal_the_node_and_controls_are_rejected(self):
        run = subprocess.run([sys.executable, '-B', PACKET / 'verify.py', '--self-test'], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout.count('control rejected:'), 12)


if __name__ == '__main__':
    unittest.main()
