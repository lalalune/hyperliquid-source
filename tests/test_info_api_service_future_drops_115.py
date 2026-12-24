"""Recorded comparison for node 115 info service future destructors."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import load_registry  # noqa: E402
from registry_history import packet_row  # noqa: E402

PACKET = ROOT / 'research/work-items/RE-015-node115-info-api-service-future-drops'


class InfoApiServiceFutureDropsTest(unittest.TestCase):
    def test_recorded_bodies_and_negative_controls(self):
        run = subprocess.run([sys.executable, '-B', str(PACKET / 'verify.py'), '--self-test'],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn('10 negative controls rejected', run.stdout)
        self.assertIn('PASS: 6 FDEs, 774 B compared, 676 raw-equal, 100 relocation bytes', run.stdout)

    def test_registered_windows_use_this_packet(self):
        rows = {r['start']: r for r in load_registry(ROOT)['windows']}
        for record in json.loads((PACKET / 'records.json').read_text())['records']:
            row = rows[record['start']]
            self.assertEqual((row['id'], row['end'], row['component']),
                             (record['id'], record['end'], 'info-api'))
            self.assertEqual(row['target_body_sha256'], record['target_sha256'])
            own = str((PACKET / 'records.json').relative_to(ROOT))
            if row['evidence'] != own and record['id'] not in (ROOT / row['evidence']).read_text():
                # a later packet that does not name this window must keep its row
                self.assertEqual(packet_row(self, row, PACKET.name)['evidence'], own)


if __name__ == '__main__':
    unittest.main()
