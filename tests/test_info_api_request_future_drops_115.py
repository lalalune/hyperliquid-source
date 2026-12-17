"""Recorded comparison for the four node 115 boxed name-request future destructors."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import load_registry  # noqa: E402

PACKET = ROOT / 'research/work-items/RE-015-node115-info-api-request-future-drops'


class InfoApiRequestFutureDropsTest(unittest.TestCase):
    def test_recorded_bodies_and_negative_controls(self):
        run = subprocess.run([sys.executable, '-B', str(PACKET / 'verify.py'), '--self-test'],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn('10 negative controls rejected', run.stdout)
        self.assertIn('PASS: 4 FDEs, 736 B compared, 672 raw-equal, 64 relocation bytes', run.stdout)

    def test_registered_windows_use_this_packet(self):
        rows = {r['start']: r for r in load_registry(ROOT)['windows']}
        for record in json.loads((PACKET / 'records.json').read_text())['records']:
            row = rows[record['start']]
            self.assertEqual((row['id'], row['end'], row['component']),
                             (record['id'], record['end'], 'info-api'))
            self.assertEqual(row['target_body_sha256'], record['target_sha256'])
            own = str((PACKET / 'records.json').relative_to(ROOT))
            if row['evidence'] != own:
                # a later relocation-placement packet may take over the row; it must name this window
                self.assertIn(record['id'], (ROOT / row['evidence']).read_text())


if __name__ == '__main__':
    unittest.main()
