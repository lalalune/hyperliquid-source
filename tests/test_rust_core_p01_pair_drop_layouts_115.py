'''RE-001-node115-p01-pair-drop-layouts: committed bodies against node #115 and their registry rows (#11390).'''
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NAME = 'RE-001-node115-p01-pair-drop-layouts'
ITEM = ROOT / 'research/work-items' / NAME


class PairDropLayouts(unittest.TestCase):
    def test_recorded_bodies(self):
        done = subprocess.run([sys.executable, '-B', str(ITEM / 'rebuild.py'), '--recorded'],
                              capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn('2 functions, 746 bytes: 623 raw-equal', done.stdout)
        self.assertIn('2 bit flips, 2 one-byte shifts', done.stdout)

    def test_withdrawn_rows(self):
        names = json.loads((ITEM / 'withdrawn.json').read_text())['withdrawn']
        records = json.loads((ITEM / 'records.json').read_text())['records']
        self.assertEqual([int(w['start'], 16) for w in names], [r['start'] for r in records])
        shard = json.loads((ROOT / names[0]['superseded_in']).read_text())['windows']
        ids = ' '.join(w['id'] for w in shard)
        for w in names:
            self.assertIn(w['superseded_by'], ids)


if __name__ == '__main__':
    unittest.main()
