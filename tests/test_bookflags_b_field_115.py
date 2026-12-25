"""Controls for the BookFlags key `b` field writer at 0x37bb4f0 in node #115 (issue #3919)."""
import copy
from hashlib import sha256
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-010-i3919-bookflags-b-field'
BASE = ROOT / 'research/work-items/RE-010-p15-bookflags-abci-copy'
SHARD = ROOT / 'research/byte-windows/exchange-3919-dec24.json'


class BookFlagsBFieldTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = runpy.run_path(str(PACKET / 'compare.py'))
        cls.image = cls.m['image']()
        cls.doc = json.loads((PACKET / 'comparison.json').read_text())
        cls.blob = (PACKET / 'bodies.bin').read_bytes()
        cls.rec = cls.doc['records'][0]

    def rejects(self, doc, blob=None):
        with self.assertRaises(ValueError):
            self.m['measure'](self.image, doc, self.blob if blob is None else blob)

    def test_stored_result(self):
        totals = self.m['measure'](self.image, self.doc, self.blob)
        self.assertEqual(totals, dict(windows=2, bytes=2210, raw_equal_bytes=2021,
                                      equal_outside_relocations=1978, constants_equal=16))
        r = self.rec
        self.assertEqual((r['start'], r['end'], r['key']), (0x37bb4f0, 0x37bb695, 'b'))
        self.assertEqual((r['masked_bytes'], r['differing_offsets']), (40, []))
        # The three keys: b, e (both one byte) and er (two bytes) are the #115 bytes.
        self.assertEqual([(c['bytes'], c['equal']) for c in r['constants']],
                         [('62', True), ('65', True), ('6572', True)])
        self.assertEqual(self.doc['records'][1]['start'], 0x3699a90)
        self.assertEqual(self.doc['records'][1]['differing_offsets'], [])

    def test_every_single_bit_flip_outside_relocations_is_detected(self):
        r = self.rec
        target = self.image.body(r['start'])
        body = self.blob[r['source_offset']:r['source_offset'] + r['end'] - r['start']]
        mask = self.m['masked'](len(body), r['relocations'])
        flips = 0
        for i in range(len(body)):
            if i in mask:
                continue
            for bit in range(8):
                bad = bytearray(body)
                bad[i] ^= 1 << bit
                self.assertEqual(self.m['compare'](target, bytes(bad), r['relocations'])['differing_offsets'], [i])
                bad_target = bytearray(target)
                bad_target[i] ^= 1 << bit
                self.assertEqual(self.m['compare'](bytes(bad_target), body, r['relocations'])['differing_offsets'], [i])
                flips += 1
        self.assertEqual(flips, 8 * (421 - 40))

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

    def test_harness_differs_from_base_only_in_field_b(self):
        mine = (PACKET / 'harness/l/src/records.rs').read_text().splitlines()
        theirs = (BASE / 'harness/l/src/records.rs').read_text().splitlines()
        self.assertEqual([a for a in mine if a not in theirs], ['    pub r#b: BField,'])
        self.assertEqual([a for a in theirs if a not in mine], ['    pub r#b: Opaque<8, 88>,'])
        lib = (PACKET / 'harness/l/src/lib.rs').read_text()
        self.assertTrue(lib.startswith((BASE / 'harness/l/src/lib.rs').read_text()))
        self.assertIn('skip_serializing_if = "indexmap::IndexMap::is_empty"', lib)
        for name in ('b/Cargo.toml', 'b/src/main.rs'):
            self.assertEqual((PACKET / 'harness' / name).read_bytes(), (BASE / 'harness' / name).read_bytes(), name)
        self.assertNotIn('registry+', (PACKET / 'harness/Cargo.lock').read_text())
        self.assertIn('#[inline(always)]', (PACKET / 'build.sh').read_text())

    def test_registered_window(self):
        rows = [w for w in json.loads(SHARD.read_text())['windows'] if w['id'].startswith('node115-exchange-bookflags-b-')]
        self.assertEqual([w['id'] for w in rows], ['node115-exchange-bookflags-b-37bb4f0'])
        w, r = rows[0], self.rec
        self.assertEqual((w['start'], w['end'], w['component']), (r['start'], r['end'], 'exchange'))
        self.assertEqual(w['source']['body_sha256'], r['source_body_sha256'])
        self.assertEqual(w['target_body_sha256'], r['target_body_sha256'])
        self.assertEqual(w['relocations']['pointer'], ['records', 0, 'relocations'])
        index = json.loads((ROOT / 'research/byte-windows.json').read_text())
        for name in ('bodies.bin', 'comparison.json'):
            rel = (PACKET / name).relative_to(ROOT).as_posix()
            self.assertEqual(index['evidence_sha256'][rel], sha256((PACKET / name).read_bytes()).hexdigest())


if __name__ == '__main__':
    unittest.main()
