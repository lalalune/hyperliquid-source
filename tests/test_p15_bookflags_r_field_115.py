"""Controls for the BookFlags field r writer 0x37bbf20 (issue #11389)."""
import copy
from hashlib import sha256
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-010-p15-bookflags-r-field'
BASE = ROOT / 'research/work-items/RE-010-p15-bookflags-abci-copy'


class BookFlagsRFieldTests(unittest.TestCase):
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
        self.assertEqual(totals, dict(windows=1, bytes=886, raw_equal_bytes=834,
                                      equal_outside_relocations=822, constants_equal=4))
        r = self.doc['records'][0]
        self.assertEqual((r['start'], r['end'], r['differing_offsets']), (0x37bbf20, 0x37bc296, []))
        self.assertEqual([c['bytes'] for c in r['constants']], ['72', '75', '70', '74'])

    def test_edits_are_rejected(self):
        for edit in (lambda r: r.update(end=r['end'] - 1),
                     lambda r: r['relocations'].pop(),
                     lambda r: r['relocations'][0].update(offset=r['relocations'][0]['offset'] + 1),
                     lambda r: r.update(raw_equal_bytes=r['raw_equal_bytes'] + 1),
                     lambda r: r['constants'][0].update(equal=False),
                     lambda r: r.update(start=r['start'] + 16)):
            doc = copy.deepcopy(self.doc)
            edit(doc['records'][0])
            self.rejects(doc)

    def test_changed_source_byte(self):
        blob = bytearray(self.blob)
        blob[1] ^= 1
        doc = copy.deepcopy(self.doc)
        doc['bodies_sha256'] = sha256(blob).hexdigest()
        row = doc['records'][0]
        row['source_body_sha256'] = sha256(blob[:row['end'] - row['start']]).hexdigest()
        self.rejects(doc, bytes(blob))

    def test_harness_differs_only_in_field_r(self):
        old = (BASE / 'harness/l/src/records.rs').read_text().splitlines()
        new = (PACKET / 'harness/l/src/records.rs').read_text().splitlines()
        self.assertEqual([a for a in old if a not in new], ['    pub r' + chr(35) + 'r: Opaque<9, 48>,'])
        self.assertEqual([a for a in new if a not in old], ['    pub r' + chr(35) + 'r: RField,'])
        for name in ('b/Cargo.toml', 'b/src/main.rs'):
            self.assertEqual((PACKET / 'harness' / name).read_bytes(), (BASE / 'harness' / name).read_bytes(), name)
        lib = (PACKET / 'harness/l/src/lib.rs').read_text()
        self.assertIn('skip_serializing_if = "skip_helpers::is_default"', lib)
        self.assertIn('pub t: ring_map::RingMap<u64, Opaque<13, 176>>,', lib)

    def test_registered_window(self):
        shard = json.loads((ROOT / 'research/byte-windows/dep-vendored-crates-p15.json').read_text())
        rows = [w for w in shard['windows'] if w['id'].startswith('node115-p15-bookflags-r-')]
        self.assertEqual([w['id'] for w in rows], ['node115-p15-bookflags-r-37bbf20'])
        w, r = rows[0], self.doc['records'][0]
        self.assertEqual((w['start'], w['end']), (r['start'], r['end']))
        self.assertEqual(w['source']['body_sha256'], r['source_body_sha256'])
        self.assertEqual(w['dependency'], 'vendored-crates')
        self.assertNotIn('partial', w['source_kind'])
        index = json.loads((ROOT / 'research/byte-windows.json').read_text())
        for name in ('bodies.bin', 'comparison.json'):
            rel = (PACKET / name).relative_to(ROOT).as_posix()
            self.assertEqual(index['evidence_sha256'][rel], sha256((PACKET / name).read_bytes()).hexdigest())


if __name__ == '__main__':
    unittest.main()
