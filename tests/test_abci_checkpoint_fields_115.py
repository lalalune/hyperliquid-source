"""Offline replay of the four RE-009 #3923 checkpoint field comparisons."""
import hashlib
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT/'research/work-items/RE-009-node115-abci-checkpoint-fields'
sys.path.insert(0, str(ROOT/'tools'))
from byte_progress import compare
from elf_index import unwind_index
from fde_extents import eh_frame_records

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
EXPECTED = {
    0x2ce7b40: ('pt', 1442, 1264, 1262, 45),
    0x5676590: ('pt', 1442, 1285, 1262, 45),
    0x5674790: ('blp', 1886, 1711, 1670, 54),
    0x5677a50: ('msc', 978, 894, 874, 26),
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


class CheckpointFields(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((PACKET/'records.json').read_bytes())
        cls.blob = (PACKET/'bodies.bin').read_bytes()
        cls.elf = (ROOT/'artifacts/node/115/hl-node').read_bytes()
        sections, index = unwind_index(cls.elf)
        cls.sections = [s for s in sections if s['flags'] & 2 and s['type'] != 8]
        _, rows = eh_frame_records(cls.elf, sections)
        cls.fdes = {r['start']: r for r in rows}
        cls.index = {(r['start'], r['fde']) for r in index}

    def read(self, va, n):
        s, = [s for s in self.sections if 0 <= va-s['address'] <= s['size']-n]
        off = s['offset'] + va-s['address']
        return self.elf[off:off+n]

    def test_sources_and_extents(self):
        self.assertEqual(self.doc['node115'], SHA)
        self.assertEqual(sha(self.elf), SHA)
        self.assertEqual(len(self.blob), 1442 + 1886 + 978)
        for path, digest in self.doc['inputs'].items():
            self.assertEqual(sha((PACKET/path).read_bytes()), digest)
        windows = json.loads((ROOT/'research/byte-windows/abci-checkpoint-fields.json').read_bytes())['windows']
        self.assertEqual([x['start'] for x in windows], list(EXPECTED))
        for i, (w, r) in enumerate(zip(windows, self.doc['records'], strict=True)):
            va = r['start']
            key, size, raw, fixed, count = EXPECTED[va]
            self.assertEqual((w['target'], w['component'], w['start'], w['end']),
                             ('node115', 'abci', va, va+size))
            orig = w
            while orig.get('relocations') is None and 'prior_candidate' in orig:
                orig = orig['prior_candidate']
            self.assertEqual(orig['relocations']['pointer'], ['records', i, 'relocations'])
            self.assertEqual((r['key'], r['end'], len(r['relocations'])), (key, va+size, count))
            n = r['source_offset']
            src = self.blob[n:n+size]
            native = self.read(va, size)
            self.assertEqual(bytes.fromhex(r['target']), native)
            self.assertEqual(orig['source']['offset'], n)
            self.assertEqual((orig['source']['body_sha256'], w['target_body_sha256']), (sha(src), sha(native)))
            result = compare(src, native, r['relocations'])
            self.assertEqual(result, r['comparison'])
            self.assertTrue(result['relocation_qualified'])
            self.assertEqual((result['raw_equal_bytes'], result['equal_non_relocation_bytes']), (raw, fixed))
            for invalid in (src[1:], src+b'\0'):
                with self.assertRaises(ValueError):
                    compare(invalid, native, r['relocations'])
            self.assertFalse(compare(bytes([src[0]^1])+src[1:], native, r['relocations'])['relocation_qualified'])

    def test_referenced_data_helpers_and_callers(self):
        children = {h['start']: h for h in self.doc['children']}
        hits = set()
        for r in self.doc['records']:
            a = r['start']
            for c in r['callers']:
                code = bytes.fromhex(c['bytes'])
                self.assertEqual(code, self.read(c['argument'], len(code)))
                self.assertEqual(code[-5], 0xe8)
                self.assertEqual(c['site']+5+struct.unpack_from('<i', code, len(code)-4)[0], a)
            for slot, link in zip(r['relocations'], r['bindings'], strict=True):
                off = slot['offset']
                self.assertEqual((link['offset'], slot['width'], slot['addend']), (off, 4, -4))
                self.assertEqual(self.blob[r['source_offset']+off:r['source_offset']+off+4], bytes(4))
                dest = a+off+4+struct.unpack('<i', self.read(a+off, 4))[0]
                self.assertEqual(link['destination'], dest)
                if slot['kind'] == 2:
                    literal = link['role'].encode()
                    self.assertEqual(self.read(dest, len(literal)), literal)
                else:
                    self.assertEqual((slot['kind'], self.read(a+off-1, 1)), (4, b'\xe8'))
                    self.assertEqual(children[dest]['role'], link['role'])
                    hits.add(dest)
        self.assertEqual(hits, children.keys())
        self.assertEqual(len(hits), 40)
        for dest, h in children.items():
            native = self.read(dest, self.fdes[dest]['end']-dest)
            self.assertEqual(sha(native), h['native_sha256'])
            helper = self.doc['helpers'][h['role']]
            code = bytes.fromhex(helper['code'])
            cmp = compare(code, native, helper['relocations']) if len(code) == len(native) else None
            self.assertEqual(cmp, h['comparison'])
            if 'serialize_field17h' in helper['symbol']:
                self.assertTrue(cmp['relocation_qualified'])
            if 'literal' in helper:
                self.assertEqual(self.read(h['literal'], len(h['role'])), helper['literal'].encode())

    def test_cie_and_fde(self):
        for r in self.doc['records']:
            a = r['start']
            row = self.fdes[a]
            self.assertEqual(r['frame'], row)
            self.assertIn((a, row['fde']), self.index)
            self.assertIsNone(row['lsda'])
            cie = bytes.fromhex(r['cie'])
            self.assertEqual(cie, self.read(row['cie'], len(cie)))
            frame = bytearray.fromhex(r['object_fde'])
            self.assertEqual(frame[8:12], bytes(4))
            struct.pack_into('<Ii', frame, 4, row['fde']+4-row['cie'], a-row['fde']-8)
            self.assertEqual(frame, self.read(row['fde'], len(frame)))
            self.assertEqual(frame.hex(), r['target_fde'])
            frame[-1] ^= 1
            self.assertNotEqual(frame, self.read(row['fde'], len(frame)))

    def test_wrong_keys_evade_the_mask_but_wrong_types_fail(self):
        for r in self.doc['records']:
            original = bytes.fromhex(r['target'])
            wrong = self.doc['controls']['keys_'+r['key']]
            typed = self.doc['controls']['shape_'+r['key']]
            self.assertTrue(compare(bytes.fromhex(wrong['code']), original, wrong['relocations'])['relocation_qualified'])
            keys = [b['role'] for b, s in zip(r['bindings'], r['relocations']) if s['kind'] == 2]
            self.assertEqual(sum(k != x for k, x in zip(keys, wrong['keys'], strict=True)), 1)
            self.assertNotEqual(len(bytes.fromhex(typed['code'])), len(original))


if __name__ == '__main__':
    unittest.main()
