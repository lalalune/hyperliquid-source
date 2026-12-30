"""Offline checks of RE-006-node115-transport-4of4-dec24-build-mode-cell."""
import csv
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
ITEMS = ROOT / 'research/work-items'
PACKET = ITEMS / 'RE-006-node115-transport-4of4-dec24-build-mode-cell'


class BuildModeCell(unittest.TestCase):
    def test_manifest_covers_the_packet(self):
        listed = [line.split('  ', 1) for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines()]
        for digest, name in listed:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        files = {str(p.relative_to(PACKET)) for p in PACKET.rglob('*') if p.is_file() and '__pycache__' not in p.parts}
        self.assertEqual({name for _, name in listed}, files - {'MANIFEST.sha256'})
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-006-node115-transport-4of4-dec24-build-mode-cell/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'offline.log', 'records.json', 'verify.py'])

    def test_the_operands_are_those_the_closure_names(self):
        with (ITEMS / 'RE-012-i3911-transport-identity-closure/statics.tsv').open() as stream:
            named = {(r['window'], int(r['field'])) for r in csv.DictReader(stream, delimiter='\t') if r['static'] == '0x64f01c0'}
        ours = {(r['start'], off) for r in json.loads((PACKET / 'records.json').read_text())['windows'] for off in r['operands']}
        self.assertEqual(len(ours), 30)
        self.assertLessEqual(named, ours)  # its owner may take the result over

    @unittest.skipUnless((ROOT / 'artifacts/node/115/hl-node').exists(), 'node #115 binary required')
    def test_records_agree_with_the_node(self):
        run = subprocess.run([sys.executable, '-B', PACKET / 'verify.py', '--self-test'], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertTrue((PACKET / 'offline.log').read_text().endswith(run.stdout))
        self.assertEqual(run.stdout.count('control rejected: '), 15)


if __name__ == '__main__':
    unittest.main()
