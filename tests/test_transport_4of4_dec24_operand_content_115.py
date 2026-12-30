"""Offline checks of RE-006-node115-transport-4of4-dec24-operand-content."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-006-node115-transport-4of4-dec24-operand-content'


class OperandContent(unittest.TestCase):
    def test_manifest_covers_the_packet(self):
        rows = [line.split('  ', 1) for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines()]
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        files = {str(p.relative_to(PACKET)) for p in PACKET.rglob('*') if p.is_file() and '__pycache__' not in p.parts}
        self.assertEqual({name for _, name in rows}, files - {'MANIFEST.sha256'})
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-006-node115-transport-4of4-dec24-operand-content/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'offline.log', 'records.json', 'verify.py'])

    def test_records_name_no_local_folder(self):
        for window in json.loads((PACKET / 'records.json').read_text())['windows']:
            text = json.dumps(window['fields'])
            for folder in (str(ROOT).encode(), str(Path.home()).encode() + b'/', b'/workspace/', b'/tmp/'):
                self.assertFalse(folder.hex() in text, (window['start'], folder))

    @unittest.skipUnless((ROOT / 'artifacts/node/115/hl-node').exists(), 'node #115 binary required')
    def test_content_is_judged_again_and_controls_are_rejected(self):
        run = subprocess.run([sys.executable, '-B', PACKET / 'verify.py', '--self-test'], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn('89 windows, 518 data operands: 392 equal, 23 equal by the build-mode packet, '
                      '102 only a path or line difference, 1 open: a stand-in initializer', run.stdout)
        self.assertIn('18 controls rejected', run.stdout)


if __name__ == '__main__':
    unittest.main()
