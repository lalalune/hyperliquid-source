"""Offline checks of RE-006-node115-transport-4of4-dec24-raw-equal-wave10."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-006-node115-transport-4of4-dec24-raw-equal-wave10'


class RawEqualWave10(unittest.TestCase):
    def test_manifest_covers_the_packet(self):
        rows = [line.split('  ', 1) for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines()]
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        files = {str(p.relative_to(PACKET)) for p in PACKET.rglob('*') if p.is_file() and '__pycache__' not in p.parts}
        self.assertEqual({name for _, name in rows}, files - {'MANIFEST.sha256'})
        self.assertEqual(sorted(name for _, name in rows), ['README.md', 'offline.log', 'placed.bin', 'records.json', 'rule.json', 'verify.py'])

    def test_read_fields_are_only_the_three_that_the_readme_names(self):
        windows = json.loads((PACKET / 'records.json').read_text())
        rules = {r['start']: Counter(f['rule'].split(':')[0] for f in r['fields']) for r in windows}
        for start in ('0x1505980', '0x17409d0'):
            self.assertEqual(rules[start], {'unit': 4, 'wave 9': 8})
        self.assertEqual([f['offset'] for r in windows for f in r['fields'] if f['rule'] == 'read'], [37, 400, 846])

    @unittest.skipUnless((ROOT / 'artifacts/node/115/hl-node').exists(), 'node #115 binary required')
    def test_fields_follow_from_the_rules_and_controls_are_rejected(self):
        run = subprocess.run([sys.executable, '-B', PACKET / 'verify.py', '--self-test'], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout.count('bytes equal;'), 3)
        self.assertEqual(run.stdout.count('control rejected:'), 11)


if __name__ == '__main__':
    unittest.main()
