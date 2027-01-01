"""Offline checks of RE-009-i3910-storage-dec24-route-release."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-009-i3910-storage-dec24-route-release'


class RouteRelease(unittest.TestCase):
    def test_manifest_covers_the_packet(self):
        rows = [line.split('  ', 1) for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines()]
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        files = {str(p.relative_to(PACKET)) for p in sorted(PACKET.rglob('*')) if p.is_file() and '__pycache__' not in p.parts}
        self.assertEqual({name for _, name in rows}, files - {'MANIFEST.sha256'})

    def test_lock_file_names_no_registry(self):
        self.assertNotIn('registry+', (PACKET / 'harness/Cargo.lock').read_text())

    def test_proposed_window_is_the_placed_body(self):
        window = json.loads((PACKET / 'proposed-window.json').read_text())['window']
        digest = hashlib.sha256((PACKET / 'placed.bin').read_bytes()).hexdigest()
        self.assertEqual(window['end'] - window['start'], 153)
        self.assertEqual({window['source']['body_sha256'], window['target_body_sha256']}, {digest})

    @unittest.skipUnless((ROOT / 'artifacts/node/115/hl-node').exists(), 'node #115 binary required')
    def test_placed_body_equals_the_node_and_controls_are_rejected(self):
        run = subprocess.run([sys.executable, '-B', PACKET / 'verify.py', '--self-test'], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout.count('control rejected:'), 14)


if __name__ == '__main__':
    unittest.main()
