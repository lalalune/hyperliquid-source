'''RE-001-node115-p01-pair-drop-layouts: committed bodies against node #115 and their registry rows (#11390).'''
import json
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))  # tests/, for replaced_rows
from replaced_rows import DEPENDENCY_WAVES, unfilled  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
NAME = 'RE-001-node115-p01-pair-drop-layouts'
ITEM = ROOT / 'research/work-items' / NAME


class PairDropLayouts(unittest.TestCase):
    def test_recorded_bodies(self):
        done = subprocess.run([sys.executable, '-B', str(ITEM / 'rebuild.py'), '--recorded'],
                              capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn('3 functions, 1111 bytes: 930 raw-equal', done.stdout)
        self.assertIn('3 bit flips, 3 one-byte shifts', done.stdout)

    def test_withdrawn_rows(self):
        names = json.loads((ITEM / 'withdrawn.json').read_text())['withdrawn']
        records = json.loads((ITEM / 'records.json').read_text())['records']
        self.assertEqual([int(w['start'], 16) for w in names], [r['start'] for r in records][:2])
        shard = json.loads((ROOT / names[0]['superseded_in']).read_text())['windows']
        ids = ' '.join(w['id'] for w in shard)
        for w in names:
            self.assertIn(w['superseded_by'], ids)

    def test_registered_row(self):
        records = json.loads((ITEM / 'records.json').read_text())['records']
        shard = json.loads((ROOT / 'research/byte-windows/rust-core-p01-pair-drop-layouts.json').read_text())['windows']
        self.assertEqual(len(shard), 1)
        # The row as this packet registered it; the rust-core relocation wave 3 filled its fields since and stores
        # the body at another offset of its own placed.bin.
        w, r = unfilled(shard[0], DEPENDENCY_WAVES), records[2]
        self.assertEqual(w['source']['path'], 'research/work-items/' + NAME + '/bodies.bin')
        self.assertEqual((w['start'], w['end'], r['start']), (r['start'], r['end'], 0x5a3ded0))
        self.assertEqual(w['source']['offset'], r['source_offset'])
        self.assertEqual(w['source']['body_sha256'], r['source_body_sha256'])
        self.assertEqual(w['relocations']['pointer'], ['records', 2, 'relocations'])
        self.assertEqual(w['dependency'], 'rust-core')


if __name__ == '__main__':
    unittest.main()
