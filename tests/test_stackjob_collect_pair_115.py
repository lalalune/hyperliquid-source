"""Controls for rayon-core StackJob drop glue in node #115 (issue #3928): the 377-byte collect-pair jobs."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-i3928-stackjob-collect-pair-115'


class JobDropTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location('stackjob_collect_pair', PACKET / 'census.py')
        cls.m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.m)
        cls.doc = json.loads((PACKET / 'census.json').read_bytes())
        cls.blob = (PACKET / 'bodies.bin').read_bytes()

    def rejects(self, doc, blob=None):
        with self.assertRaises(ValueError):
            self.m.join.verify(doc, self.blob if blob is None else blob)

    def test_records(self):
        totals = self.m.join.verify(self.doc, self.blob)
        self.assertEqual((totals['fdes'], totals['bytes'], totals['raw_equal_bytes'], totals['shapes']), (2, 754, 658, 2))
        self.assertTrue(all('drop_in_place' in r['symbol'] and 'rayon_core..job..StackJob' in r['symbol'] for r in self.doc['records']))

    def test_changed_body_or_extent(self):
        blob = bytearray(self.blob)
        row = self.doc['records'][0]
        masked = {f['offset'] + i for f in row['relocations'] for i in range(4)}
        blob[row['source_offset'] + next(i for i in range(row['end'] - row['start']) if i not in masked)] ^= 1
        changed = copy.deepcopy(self.doc)
        changed['bodies_sha256'] = hashlib.sha256(blob).hexdigest()
        for r in changed['records']:
            r['source_body_sha256'] = hashlib.sha256(blob[r['source_offset']:r['source_offset'] + r['end'] - r['start']]).hexdigest()
        self.rejects(changed, bytes(blob))
        for edit in (lambda r: r.update(end=r['end'] - 1), lambda r: r['relocations'].pop(),
                     lambda r: r.update(symbol='_ZN9cold_join4leaf17h0E')):
            changed = copy.deepcopy(self.doc)
            edit(changed['records'][0])
            self.rejects(changed)

    def test_owner_rule(self):
        owner = self.m.owner
        self.assertEqual(owner('_ZN4core3ptr99drop_in_place$LT$rayon_core..job..StackJob$LT$cold_join..X$GT$$GT$17h0E'), 'rayon_core')
        self.assertIsNone(owner('_ZN9cold_join4leaf17h0E'))
        self.assertIsNone(owner('_ZN4core3ptr40drop_in_place$LT$cold_join..Drain$GT$17h0E'))
        self.assertIsNone(owner('_ZN10rayon_core8registry8Registry14in_worker_cold17h0E'))

    def test_registry_rows(self):
        live = {w['id']: w for w in self.m.join.load_registry(ROOT)['windows']}
        rows = self.m.windows(self.doc)
        self.assertEqual(len(rows), 2)
        for w in rows:
            self.assertEqual(live[w['id']], w)
            self.assertEqual(w['dependency'], 'vendored-crates')
            self.assertIn('stand-ins', w['label'])


if __name__ == '__main__':
    unittest.main()
