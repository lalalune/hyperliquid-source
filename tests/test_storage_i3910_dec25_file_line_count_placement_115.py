"""Offline checks of RE-009-i3910-storage-dec24-file-line-count-placement."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-009-i3910-storage-dec24-file-line-count-placement'


class FileLineCountPlacement(unittest.TestCase):
    def test_manifest_covers_the_packet(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-i3910-storage-dec24-file-line-count-placement/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'offline.log', 'placed.bin', 'records.json', 'verify.py'])
        rows = [line.split('  ', 1) for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines()]
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        files = {str(p.relative_to(PACKET)) for p in PACKET.rglob('*') if p.is_file() and '__pycache__' not in p.parts}
        self.assertEqual({name for _, name in rows}, files - {'MANIFEST.sha256'})

    def test_every_field_is_placed_in_the_whole_function(self):
        row = json.loads((PACKET / 'records.json').read_text())[0]
        self.assertEqual((row['start'], row['bytes'], len(row['fields'])), ('0x1500e50', 1083, 20))
        self.assertEqual((PACKET / 'placed.bin').stat().st_size, 1083)

    @unittest.skipUnless((ROOT / 'artifacts/node/115/hl-node').exists(), 'node #115 binary required')
    def test_placed_body_equals_the_node_and_controls_are_rejected(self):
        run = subprocess.run([sys.executable, '-B', PACKET / 'verify.py', '--self-test'], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout.count('control rejected:'), 19)
        for offset in ('0x3c', '0x51'):
            self.assertIn('control rejected: joined cross-boundary +' + offset, run.stdout)


if __name__ == '__main__':
    unittest.main()
