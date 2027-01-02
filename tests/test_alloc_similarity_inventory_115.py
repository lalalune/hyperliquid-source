import csv
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-node115-alloc-similarity-inventory'
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import fde_extents  # noqa: E402


def rows(name):
    with (PACKET / name).open() as handle:
        return list(csv.DictReader(handle, delimiter='\t'))


class AllocSimilarityInventory(unittest.TestCase):
    def test_ranges_are_unwind_ranges(self):
        data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        ranges = {(r['start'], r['end']) for r in fde_extents(data)[1] if r['section'] == '.text'}
        for name in ('allocated.tsv', 'candidates.tsv'):
            found = [(int(r['start'], 16), int(r['end'], 16)) for r in rows(name)]
            self.assertEqual(len(found), len(set(found)))
            self.assertLessEqual(set(found), ranges)
        self.assertEqual(len(rows('allocated.tsv')), 1793)

    def test_candidates_add_up_to_the_snapshot(self):
        snapshot = json.loads((PACKET / 'snapshot.json').read_text(encoding='utf-8'))
        bands = snapshot['bands']
        found = rows('candidates.tsv')
        for low, high in zip(bands, bands[1:] + [{'from': 2}]):
            here = [r for r in found if low['from'] <= float(r['cosine']) < high['from']]
            alloc = [r for r in here if r['nearest_owner'] == 'rust-alloc']
            self.assertEqual(len(alloc), low['open_named_alloc'])
            self.assertEqual(sum(int(r['end'], 16) - int(r['start'], 16) for r in alloc), low['open_named_alloc_bytes'])
            self.assertEqual(sum(r['allocated'] == 'yes' for r in here), low['listed_open'])
            self.assertEqual(sum(r['allocated'] == 'yes' for r in alloc), low['listed_named_alloc'])

    def test_log_holds_the_snapshot(self):
        log = (PACKET / 'offline.log').read_text(encoding='utf-8')
        self.assertEqual(json.loads(log[log.index('{'):]), json.loads((PACKET / 'snapshot.json').read_text(encoding='utf-8')))


if __name__ == '__main__':
    unittest.main()
