"""Controls for the abci copy of the BookFlags serializer and three field writers (issue #11389)."""
import copy
from hashlib import sha256
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-010-p15-bookflags-abci-copy'
ORIGINAL = ROOT / 'research/work-items/RE-010-node115-exchange-state-serializers'


class BookFlagsAbciCopyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = runpy.run_path(str(PACKET / 'compare.py'))
        cls.image = cls.m['image']()
        cls.doc = json.loads((PACKET / 'comparison.json').read_text(encoding='utf-8'))
        cls.blob = (PACKET / 'bodies.bin').read_bytes()

    def rejects(self, doc, blob=None):
        with self.assertRaises(ValueError):
            self.m['measure'](self.image, doc, self.blob if blob is None else blob)

    def test_stored_result(self):
        totals = self.m['measure'](self.image, self.doc, self.blob)
        self.assertEqual(totals, dict(windows=5, bytes=3358, raw_equal_bytes=3016,
                                      equal_outside_relocations=2949, constants_equal=34))
        for r in self.doc['records']:
            self.assertEqual(r['differing_offsets'], [462] if r['start'] == 0x3699620 else [])
            self.assertTrue(all(c['equal'] for c in r['constants']))
        self.assertEqual([r['key'] for r in self.doc['records']], ['BookFlags', 'BookFlags-json', 'pmv', 'pma', 'mbs'])

    def test_json_copy_differs_in_one_operand(self):
        r = [r for r in self.doc['records'] if r['start'] == 0x3699620][0]
        body = self.blob[r['source_offset']:r['source_offset'] + 1134]
        target = self.image.body(0x3699620)
        self.assertEqual(target[461:468].hex(), '488bb328010000')
        self.assertEqual(body[461:468].hex(), '488db328010000')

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

    def test_body_does_not_fit_the_other_copy(self):
        self.assertNotEqual(len(self.image.body(0x27610b0)), len(self.image.body(0x3699a90)))

    def test_harness_differs_only_in_two_exercised_records(self):
        mine = (PACKET / 'harness/l/src/lib.rs').read_text(encoding='utf-8').splitlines()
        theirs = (ORIGINAL / 'harness/l/src/lib.rs').read_text(encoding='utf-8').splitlines()
        removed = [line for line in theirs if line not in mine]
        self.assertEqual([line.split('::<')[1].split('>')[0] for line in removed], ['OrderLimits', 'Others'])
        added = [line for line in mine if line not in theirs]
        self.assertIn('fn run_json<T: Serialize>(v: &T) -> usize {', added)
        self.assertIn('pub struct Others2 {', added)
        self.assertEqual(len(added), 8)
        for name in ('Cargo.toml', 'Cargo.lock', 'l/Cargo.toml', 'l/src/records.rs', 'b/Cargo.toml', 'b/src/main.rs'):
            self.assertEqual((PACKET / 'harness' / name).read_bytes(), (ORIGINAL / 'harness' / name).read_bytes(), name)

    def test_registered_windows(self):
        shard = json.loads((ROOT / 'research/byte-windows/dep-vendored-crates-p15.json').read_text(encoding='utf-8'))
        rows = {w['id']: w for w in shard['windows'] if w['id'].startswith('node115-vc15-bookflags-')}
        self.assertEqual(sorted(rows), ['node115-vc15-bookflags-3699620', 'node115-vc15-bookflags-3699a90',
                                        'node115-vc15-bookflags-37bc440',
                                        'node115-vc15-bookflags-37bc690', 'node115-vc15-bookflags-37bca00'])
        by_start = {r['start']: (i, r) for i, r in enumerate(self.doc['records'])}
        for w in rows.values():
            i, r = by_start[w['start']]
            self.assertEqual(w['end'], r['end'])
            if w.get('evidence') == 'research/work-items/RE-010-node115-agy-exchange-relocation-fields/records.json':
                self.assertEqual(w['prior_candidate']['id'], w['id'])
                w = w['prior_candidate']
            if w['start'] == 0x3699620:
                self.assertEqual(w['evidence'], 'research/work-items/RE-010-node115-bookflags-signed-entry/records.json')
                self.assertEqual(w['source']['body_sha256'],
                                 '1e9ce0803951c381d8bb49954f1dfe5f3e3a19694950a97c945988039d9904b3')
                self.assertEqual(w['prior_candidate']['id'], w['id'])
                w = w['prior_candidate']
            self.assertEqual(w['source']['body_sha256'], r['source_body_sha256'])
            self.assertEqual(w['relocations']['pointer'], ['records', i, 'relocations'])
            self.assertEqual('partial' in w['source_kind'], w['start'] == 0x3699620)
            if w['start'] not in (0x3699a90, 0x3699620):
                self.assertEqual(w['dependency'], 'vendored-crates')
                self.assertEqual(w['prior_candidate']['id'], 'node115-dcopy-%x' % w['start'])
        index = json.loads((ROOT / 'research/byte-windows.json').read_text(encoding='utf-8'))
        for name in ('bodies.bin', 'comparison.json'):
            rel = (PACKET / name).relative_to(ROOT).as_posix()
            self.assertEqual(index['evidence_sha256'][rel], sha256((PACKET / name).read_bytes()).hexdigest())


if __name__ == '__main__':
    unittest.main()
