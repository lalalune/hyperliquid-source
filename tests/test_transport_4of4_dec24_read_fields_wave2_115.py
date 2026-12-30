"""Offline checks of RE-006-node115-transport-4of4-dec24-read-fields-wave2."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-006-node115-transport-4of4-dec24-read-fields-wave2'


class ReadFields(unittest.TestCase):
    def test_manifest_covers_the_packet(self):
        rows = [line.split('  ', 1) for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines()]
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        files = {str(p.relative_to(PACKET)) for p in PACKET.rglob('*') if p.is_file() and '__pycache__' not in p.parts}
        self.assertEqual({name for _, name in rows}, files - {'MANIFEST.sha256'})
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-006-node115-transport-4of4-dec24-read-fields-wave2/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'cc', 'harness/rate-charge/Cargo.lock', 'harness/rate-charge/Cargo.toml', 'offline.log', 'records.json', 'verify.py'])

    def test_wrong_and_open_fields_are_kept(self):
        windows = json.loads((PACKET / 'records.json').read_text())['windows']
        verdicts = [f['equal'] for r in windows for f in r['fields']]
        self.assertEqual((len(windows), len(verdicts)), (8, 96))
        self.assertEqual([verdicts.count(v) for v in (True, False, None)], [64, 3, 29])

    @unittest.skipUnless((ROOT / 'artifacts/node/115/hl-node').exists(), 'node #115 binary required')
    def test_records_and_controls(self):
        run = subprocess.run([sys.executable, '-B', PACKET / 'verify.py', '--self-test'], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout.count('control rejected:'), 13)


if __name__ == '__main__':
    unittest.main()
