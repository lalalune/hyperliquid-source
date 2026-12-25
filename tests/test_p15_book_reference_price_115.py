"""Controls for the Book reference-price functions 0x38d26a0 and 0x38d2790 (issue #11389)."""
import copy
from hashlib import sha256
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-004-p15-book-reference-price'


class BookReferencePriceTests(unittest.TestCase):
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
        totals = self.m['measure'](self.image, self.doc, self.blob)
        self.assertEqual(totals, dict(windows=3, bytes=895, raw_equal_bytes=826,
                                      equal_outside_relocations=819, constants_equal=0))
        self.assertEqual([(r['start'], r['end'], r['differing_offsets']) for r in self.doc['records']],
                         [(0x38d26a0, 0x38d2788, []), (0x38d2790, 0x38d2878, []), (0x3dc44c0, 0x3dc466f, [])])

    def test_edits_are_rejected(self):
        for edit in (lambda r: r.update(end=r['end'] - 1),
                     lambda r: r['relocations'].pop(),
                     lambda r: r['relocations'][0].update(offset=r['relocations'][0]['offset'] + 1),
                     lambda r: r.update(raw_equal_bytes=r['raw_equal_bytes'] + 1),
                     lambda r: r.update(start=r['start'] + 16)):
            for i in (0, 1, 2):
                doc = copy.deepcopy(self.doc)
                edit(doc['records'][i])
                self.rejects(doc)

    def test_changed_source_byte(self):
        blob = bytearray(self.blob)
        blob[1] ^= 1
        doc = copy.deepcopy(self.doc)
        doc['bodies_sha256'] = sha256(blob).hexdigest()
        row = doc['records'][0]
        row['source_body_sha256'] = sha256(blob[:row['end'] - row['start']]).hexdigest()
        self.rejects(doc, bytes(blob))

    def test_registered_windows(self):
        shard = json.loads((ROOT / 'research/byte-windows/fp-orderbook-book-price-p15.json').read_text())
        rows = [w for w in shard['windows'] if w['id'].startswith('node115-p15-book-price-')]
        self.assertEqual([w['id'] for w in rows], ['node115-p15-book-price-38d26a0', 'node115-p15-book-price-38d2790', 'node115-p15-book-price-3dc44c0'])
        for w, r in zip(rows, self.doc['records']):
            self.assertEqual((w['start'], w['end']), (r['start'], r['end']))
            orig = w
            while isinstance(orig, dict) and orig['source']['body_sha256'] != r['source_body_sha256'] and 'prior_candidate' in orig:
                orig = orig['prior_candidate']
            self.assertEqual(orig['source']['body_sha256'], r['source_body_sha256'])
            self.assertEqual(w['component'], 'orderbook')
            self.assertNotIn('partial', w['source_kind'])
        self.assertEqual([w.get('dependency') for w in rows], [None, None, 'rust-alloc'])
        index = json.loads((ROOT / 'research/byte-windows.json').read_text())
        for name in ('bodies.bin', 'comparison.json'):
            rel = (PACKET / name).relative_to(ROOT).as_posix()
            self.assertEqual(index['evidence_sha256'][rel], sha256((PACKET / name).read_bytes()).hexdigest())


if __name__ == '__main__':
    unittest.main()
