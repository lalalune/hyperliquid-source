"""Offline checks of RE-009-node115-storage-4of4-dec24-linked-callees."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-009-node115-storage-4of4-dec24-linked-callees'


class LinkedCallees(unittest.TestCase):
    def test_manifest_covers_the_packet(self):
        rows = [line.split('  ', 1) for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines()]
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        files = {str(p.relative_to(PACKET)) for p in PACKET.rglob('*') if p.is_file() and '__pycache__' not in p.parts}
        self.assertEqual({name for _, name in rows}, files - {'MANIFEST.sha256'})
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-node115-storage-4of4-dec24-linked-callees/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'offline.log', 'records.json', 'save/Cargo.lock', 'save/Cargo.toml', 'save/src/main.rs', 'verify.py'])

    def test_lock_file_names_no_registry(self):
        self.assertNotIn('registry+', (PACKET / 'save/Cargo.lock').read_text())

    def test_every_reference_is_equal(self):
        records = json.loads((PACKET / 'records.json').read_text())
        self.assertEqual((len(records), sum(r['bytes'] for r in records)), (8, 3841))
        other = {(r['start'], f['class']) for r in records for f in r['fields']} - {
            (r['start'], c) for r in records for c in ('code', 'data', 'table', 'symbol', 'location')}
        self.assertEqual(other, {('0x38c2e00', 'cell')})

    @unittest.skipUnless((ROOT / 'artifacts/node/115/hl-node').exists(), 'node #115 binary required')
    def test_records_equal_the_node_and_controls_are_rejected(self):
        run = subprocess.run([sys.executable, '-B', PACKET / 'verify.py', '--self-test'], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout.count('control rejected:'), 12)


if __name__ == '__main__':
    unittest.main()
