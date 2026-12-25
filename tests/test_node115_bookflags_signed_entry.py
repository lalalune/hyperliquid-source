"""Node #115 BookFlags JSON comparisons and negative controls, RE-010 #11389."""
from copy import deepcopy
import json
from pathlib import Path
import runpy
import unittest
from unittest.mock import patch


PACKET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-node115-bookflags-signed-entry'


class SignedEntryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = runpy.run_path(str(PACKET / 'rebuild.py'))
        cls.image = cls.m['TOOLS']['image']()
        cls.doc = json.loads((PACKET / 'records.json').read_bytes())
        cls.blob = (PACKET / 'bodies.bin').read_bytes()

    def test_complete_extents(self):
        self.m['verify'](self.image, self.doc, self.blob)
        self.assertEqual([len(self.image.body(a)) for a in (0x3699620, 0x37ba570, 0x41d5380)], [1134, 193, 474])
        self.assertEqual([len(r['constants']) for r in self.doc['records']], [18, 2])
        self.assertEqual(self.image.at(self.image.operand(0x37ba570, 23), 3), b'pma')

    def test_existing_foundation_writer_has_identical_bytes_and_field_layout(self):
        packet = PACKET.parent / 'RE-001-pretty-pma-37ba570'
        row, = [r for r in json.loads((packet / 'census.json').read_bytes())['records']
                if r['start'] == 0x37ba570]
        start = row['source_offset']
        self.assertEqual((packet / 'bodies.bin').read_bytes()[start:start + 193], self.blob[1134:])
        relocations = [{k: r[k] for k in ('offset', 'width', 'kind', 'addend')}
                       for r in self.doc['records'][1]['relocations']]
        self.assertEqual(row['relocations'], relocations)
        self.assertEqual(row['target_body_sha256'], self.doc['records'][1]['target_body_sha256'])

    def test_rejects_source_changes_with_recomputed_hashes(self):
        for n, offsets in enumerate(((0, 90, 462, 474, 1133), (0, 23, 55, 91, 192))):
            for offset in offsets:
                with self.subTest(row=n, offset=offset):
                    doc = deepcopy(self.doc)
                    r = doc['records'][n]
                    start = r['source_offset']
                    blob = bytearray(self.blob)
                    blob[start + offset] ^= 1
                    blob = bytes(blob)
                    doc['bodies_sha256'] = self.m['sha'](blob)
                    r['source_body_sha256'] = self.m['sha'](blob[start:start + r['end'] - r['start']])
                    with self.assertRaises(ValueError):
                        self.m['verify'](self.image, doc, blob)

    def test_rejects_changed_records(self):
        for n in (0, 1):
            for mutate in (lambda r: r.update(end=r['end'] + 1),
                           lambda r: r.update(source_offset=r['source_offset'] + 1),
                           lambda r: r.update(target_body_sha256='0' * 64),
                           lambda r: r['constants'][0].update(equal=False),
                           lambda r: r['relocations'][0].update(width=8),
                           lambda r: r['relocations'][0].update(offset=462),
                           lambda r: r['relocations'][0].update(addend=0),
                           lambda r: r['relocations'].pop(),
                           lambda r: r.update(raw_equal_bytes=0)):
                doc = deepcopy(self.doc)
                mutate(doc['records'][n])
                with self.assertRaises(ValueError):
                    self.m['verify'](self.image, doc, self.blob)

    def test_rejects_wrong_callee_and_redirected_call(self):
        doc = deepcopy(self.doc)
        doc['records'][1]['symbol'] = 'serialize_field_u64'
        with self.assertRaisesRegex(ValueError, 'writer reference'):
            self.m['verify'](self.image, doc, self.blob)
        original = self.image.operand
        for site in ((0x3699620, 474), (0x37ba570, 91)):
            def redirect(start, offset):
                return original(start, offset) + int((start, offset) == site)

            with patch.object(self.image, 'operand', redirect):
                with self.assertRaisesRegex(ValueError, 'call displacement'):
                    self.m['verify'](self.image, self.doc, self.blob)
