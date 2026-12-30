"""Offline checks of RE-006-node115-transport-4of4-dec24-data-wave8."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
WI = ROOT / 'research/work-items'
PACKET = WI / 'RE-006-node115-transport-4of4-dec24-data-wave8'


class DataWave8(unittest.TestCase):
    def test_manifest_covers_the_packet(self):
        rows = [line.split('  ', 1) for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines()]
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        files = {str(p.relative_to(PACKET)) for p in PACKET.rglob('*') if p.is_file() and '__pycache__' not in p.parts}
        self.assertEqual({name for _, name in rows}, files - {'MANIFEST.sha256'})
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-006-node115-transport-4of4-dec24-data-wave8/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'compiled.bin', 'offline.log', 'records.json', 'verify.py'])

    def test_lock_file_names_no_registry(self):
        self.assertNotIn('registry+', (WI / 'RE-012-i3911-b-blocking-recv/Cargo.lock').read_text())

    def test_window_is_the_compiled_location(self):
        w, = json.loads((ROOT / 'research/data-windows/fp-transport-4of4-dec24-data-wave8.json').read_text())['data_windows']
        body = (PACKET / 'compiled.bin').read_bytes()
        self.assertEqual((w['address'], w['size'], w['dependency']), (0x64377f0, len(body), 'vendored-crates'))
        self.assertEqual({w['target_body_sha256'], w['source']['body_sha256']}, {hashlib.sha256(body).hexdigest()})

    def test_only_the_pointer_table_stays_unregistered(self):
        listed = (WI / 'RE-006-node115-transport-4of4-dec24-identity-ledger/unregistered.txt').read_text().split()
        self.assertEqual(listed, [json.loads((PACKET / 'records.json').read_text())['vtable']['address']])

    @unittest.skipUnless((ROOT / 'artifacts/node/115/hl-node').exists(), 'node #115 binary required')
    def test_records_equal_the_node_and_controls_are_rejected(self):
        run = subprocess.run([sys.executable, '-B', PACKET / 'verify.py', '--self-test'], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout.count('control rejected:'), 13)


if __name__ == '__main__':
    unittest.main()
