"""Recorded comparison for the node 115 validatorL1Votes row destructor below the info reply selector."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

from replaced_rows import packet_rows

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import load_registry  # noqa: E402

PACKET = ROOT / 'research/work-items/RE-015-i3921-validator-l1-votes-row-drop'


class InfoApiValidatorL1VotesRowDropTest(unittest.TestCase):
    def test_recorded_body_and_negative_controls(self):
        run = subprocess.run([sys.executable, '-B', str(PACKET / 'verify.py'), '--self-test'],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn('12 negative controls rejected', run.stdout)
        self.assertIn('PASS: 1 FDEs, 1022 B compared, 879 raw-equal, 152 relocation bytes', run.stdout)

    def test_walk_reaches_the_row_through_the_vec_destructor(self):
        doc = json.loads((PACKET / 'records.json').read_text())
        walk = doc['walk']
        self.assertIn('0x2f02100', walk['equal'])
        self.assertIn('0x2ee8d20', walk['equal'])
        self.assertEqual(list(walk['folded']), ['0x2f0cdf0'])
        self.assertEqual((len(walk['equal']), len(walk['different'])), (115, 60))

    def test_registered_window_uses_this_packet(self):
        rows = {r['start']: r for r in load_registry(ROOT)['windows']}
        own = str((PACKET / 'records.json').relative_to(ROOT))
        for record in json.loads((PACKET / 'records.json').read_text())['records']:
            row = rows[record['start']]
            self.assertEqual((row['id'], row['end'], row['component']), (record['id'], record['end'], 'info-api'))
            self.assertEqual(row['target_body_sha256'], record['target_sha256'])
            first, = packet_rows(ROOT, [row], PACKET.name)
            self.assertEqual(first['evidence'], own)


if __name__ == '__main__':
    unittest.main()
