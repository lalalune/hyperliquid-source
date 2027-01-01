"""Offline checks of RE-006-node115-transport-4of4-dec24-build-mode-initializer."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-006-node115-transport-4of4-dec24-build-mode-initializer'
SHARD = ROOT / 'research/byte-windows/serialization-mod-dec24-transport-callees.json'


class BuildModeInitializer(unittest.TestCase):
    def test_manifest_covers_the_packet(self):
        rows = [line.split('  ', 1) for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines()]
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        files = {str(p.relative_to(PACKET)) for p in sorted(PACKET.rglob('*')) if p.is_file() and '__pycache__' not in p.parts}
        self.assertEqual({name for _, name in rows}, files - {'MANIFEST.sha256'})

    def test_lock_file_names_no_registry(self):
        self.assertNotIn('registry+', (PACKET / 'harness/Cargo.lock').read_text())

    def test_window_is_the_placed_body(self):
        w, = [w for w in json.loads(SHARD.read_text())['windows'] if w['start'] == 0x1568de0]
        body = (PACKET / 'placed.bin').read_bytes()
        self.assertEqual((w['component'], w.get('dependency')), ('foundation', None))
        self.assertEqual({w['end'] - w['start'], w['source']['length'], len(body)}, {2364})
        self.assertEqual({hashlib.sha256(body).hexdigest()}, {w['target_body_sha256'], w['source']['body_sha256']})

    @unittest.skipUnless((ROOT / 'artifacts/node/115/hl-node').exists(), 'node #115 binary required')
    def test_records_equal_the_node_and_controls_are_rejected(self):
        run = subprocess.run([sys.executable, '-B', PACKET / 'verify.py', '--self-test'], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout.count('control rejected:'), 23)


if __name__ == '__main__':
    unittest.main()
