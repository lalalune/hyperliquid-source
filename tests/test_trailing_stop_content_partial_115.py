"""Controls for the partial TrailingStopOrderAction Content decoder window (issue #11389)."""
import copy
from hashlib import sha256
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
before = runpy.run_path(str(ROOT / 'research/work-items/RE-001-node115-four-list-owner-moves/owner_moves.py'))['before']  # owners of that packet's rows before it moved them
PACKET = ROOT / 'research/work-items/RE-010-p15-trailing-stop-content-partial'


class TrailingStopContentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = runpy.run_path(str(PACKET / 'compare.py'))
        cls.image = cls.m['image']()
        cls.doc = json.loads((PACKET / 'comparison.json').read_text())
        cls.blob = (PACKET / 'bodies.bin').read_bytes()

    def rejects(self, doc, blob=None):
        with self.assertRaises(ValueError):
            self.m['measure'](self.image, doc, self.blob if blob is None else blob)

    def test_stored_result(self):
        self.assertEqual(self.m['measure'](self.image, self.doc, self.blob), self.doc['totals'])
        row = self.doc['records'][0]
        self.assertEqual(row['end'] - row['start'], 6157)
        self.assertEqual(row['differing_offsets'], [6079])

    def test_edits_are_rejected(self):
        for edit in (lambda r: r.update(end=r['end'] - 1),
                     lambda r: r['relocations'].pop(),
                     lambda r: r['relocations'][0].update(offset=r['relocations'][0]['offset'] + 1),
                     lambda r: r.update(raw_equal_bytes=r['raw_equal_bytes'] + 1),
                     lambda r: r.update(differing_offsets=[])):
            doc = copy.deepcopy(self.doc)
            edit(doc['records'][0])
            self.rejects(doc)

    def test_changed_source_byte(self):
        blob = bytearray(self.blob)
        blob[100] ^= 1
        doc = copy.deepcopy(self.doc)
        doc['bodies_sha256'] = sha256(blob).hexdigest()
        row = doc['records'][0]
        row['source_body_sha256'] = sha256(blob[:row['end'] - row['start']]).hexdigest()
        self.rejects(doc, bytes(blob))

    def test_only_difference_is_a_commuted_or(self):
        row = self.doc['records'][0]
        at = row['differing_offsets'][0]
        target = self.image.body(row['start'])
        self.assertEqual(target[at - 1:at + 1], bytes.fromhex('08d8'))
        self.assertEqual(self.blob[at - 1:at + 1], bytes.fromhex('08c3'))

    def test_registered_window_preserves_partial_comparison(self):
        shard = json.loads((ROOT / 'research/byte-windows/dep-vendored-crates-p15.json').read_text())
        rows = before([w for w in shard['windows'] if w['id'] == 'node115-vc15-content-3a8cb60'])
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['dependency'], 'vendored-crates')
        packet = ROOT / 'research/work-items/RE-002-trailing-stop-size'
        new = json.loads((packet / 'records.json').read_text())['records'][0]
        cur = rows[0]
        while cur['source']['body_sha256'] != new['source_body_sha256'] and 'prior_candidate' in cur:
            cur = cur['prior_candidate']
        self.assertEqual(cur['source']['body_sha256'], new['source_body_sha256'])
        prior = cur['prior_candidate']
        self.assertEqual(prior['source']['body_sha256'], self.doc['records'][0]['source_body_sha256'])
        self.assertEqual(prior['target_body_sha256'], rows[0]['target_body_sha256'])
        self.assertEqual(new['equal_non_relocation_bytes'], 5573)
        self.assertTrue(new['relocation_qualified'])


if __name__ == '__main__':
    unittest.main()
