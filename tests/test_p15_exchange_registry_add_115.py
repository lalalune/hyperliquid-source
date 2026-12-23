"""Controls for the exchange registry add 0x369a3d0 (partial) (issue #11389)."""
import copy
from hashlib import sha256
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-008-p15-exchange-registry-add'


class ExchangeRegistryAddTests(unittest.TestCase):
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
        self.assertEqual(totals, dict(windows=1, bytes=175, raw_equal_bytes=129,
                                      equal_outside_relocations=126, constants_equal=0))
        self.assertEqual([(r['start'], r['end'], r['differing_offsets']) for r in self.doc['records']],
                         [(0x369a3d0, 0x369a47f, [21, 22, 23, 24, 28, 29, 30, 31, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55])])

    def test_edits_are_rejected(self):
        for edit in (lambda r: r.update(end=r['end'] - 1),
                     lambda r: r['relocations'].pop(),
                     lambda r: r['relocations'][0].update(offset=r['relocations'][0]['offset'] + 1),
                     lambda r: r.update(raw_equal_bytes=r['raw_equal_bytes'] + 1),
                     lambda r: r.update(start=r['start'] + 16)):
            for i in (0,):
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
        shard = json.loads((ROOT / 'research/byte-windows/exchange-registry-add-p15.json').read_text())
        rows = [w for w in shard['windows'] if w['id'].startswith('node115-p15-registry-add-')]
        self.assertEqual([w['id'] for w in rows], ['node115-p15-registry-add-369a3d0'])
        for w, r in zip(rows, self.doc['records']):
            self.assertEqual((w['start'], w['end']), (r['start'], r['end']))
            self.assertEqual(w['source']['body_sha256'], r['source_body_sha256'])
            self.assertEqual(w['component'], 'exchange')
            self.assertIn('partial', w['source_kind'])
            self.assertIn('unmatched same-extent candidate', w['label'])
        self.assertEqual([w.get('dependency') for w in rows], [None])
        index = json.loads((ROOT / 'research/byte-windows.json').read_text())
        for name in ('bodies.bin', 'comparison.json'):
            rel = (PACKET / name).relative_to(ROOT).as_posix()
            self.assertEqual(index['evidence_sha256'][rel], sha256((PACKET / name).read_bytes()).hexdigest())


if __name__ == '__main__':
    unittest.main()
