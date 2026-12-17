"""Control relocation-qualified Debug comparisons against Linux x86-64 node #115."""
from copy import copy, deepcopy
import json
from pathlib import Path
import runpy
import struct
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-node115-debug-formatter-bindings'
V = runpy.run_path(str(PACKET / 'verify.py'))


class DebugBindings(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.im = V['load_image']()
        cls.templates = json.loads((PACKET / 'templates.json').read_bytes())
        cls.code = (PACKET / 'compiler.bin').read_bytes()
        cls.report = json.loads((PACKET / 'bindings.json').read_bytes())
        cls.records = {r['start']: r for r in cls.report['functions']}

    def measure(self, im):
        return V['measure'](im, self.templates, self.code)

    def test_all_bindings_and_compiler_bodies(self):
        self.assertEqual(self.measure(self.im), self.report)
        self.assertEqual(len(self.records), 52)
        for name, count, length, raw, outside in [('roots', 15, 3990, 3527, 3510),
                                                   ('helpers', 37, 12578, 11625, 11562)]:
            totals = self.report[name]
            self.assertEqual((totals['windows'], totals['bytes'], totals['raw_equal_bytes'],
                              totals['equal_non_relocation_bytes']), (count, length, raw, outside))
            self.assertEqual(totals['relocation_qualified_windows'], count)
        for a, r in self.records.items():
            if r['role'] == 'inline list':
                self.assertEqual(a, 0x475b740)
                self.assertIsNone(r['source_offset'])
                continue
            t = self.templates[r['role']]
            n, pos = r['end']-a, r['source_offset']
            altered = bytearray(self.code[pos:pos+n])
            self.assertEqual(V['digest'](altered), r['source_body_sha256'])
            self.assertNotIn(0, [f['offset'] for f in t['fields']])
            altered[0] ^= 1
            result = V['compare'](altered, V['read'](self.im, a, n), t['fields'])
            self.assertFalse(result['relocation_qualified'])

    def test_identical_code_different_meanings(self):
        first = self.templates['Window']
        second = self.templates['Length']
        self.assertEqual(first['sha256'], second['sha256'])
        self.assertNotEqual(first['section'], second['section'])
        self.assertNotEqual(first['fields'], second['fields'])
        for va, name, child in [(0x14d3350, 'Window', 0x15ea8f0),
                                (0x16a2490, 'Length', 0x16a0c30)]:
            r = self.records[va]
            self.assertEqual(r['role'], name)
            self.assertEqual([e['callee'] for e in r['edges'] if 'callee' in e], [child, child])
        im = copy(self.im)
        im.blob = bytearray(self.im.blob)
        for p in (113, 226):
            at = 0x14d3350 + p
            struct.pack_into('<i', im.blob, im.offset(at), 0x16a0c30 - at - 4)
        # All changed bytes are masked in a plain compiler comparison.
        self.assertEqual(V['roots'](im, self.templates, self.code)[0x14d3350], 'Window')
        with self.assertRaisesRegex(ValueError, 'i32 extent'):
            self.measure(im)

    def test_substituted_table_and_literal(self):
        im = copy(self.im)
        im.relative_map = dict(self.im.relative())
        im.relative_map[0x64055a8 + 24] = im.relative_map[0x64055c8 + 24]
        with self.assertRaisesRegex(ValueError, 'usize extent|changed role'):
            self.measure(im)
        im = copy(self.im)
        im.blob = bytearray(self.im.blob)
        im.blob[im.offset(0x46c641)] ^= 1
        with self.assertRaisesRegex(ValueError, 'Utf8Error literal'):
            self.measure(im)

    def test_list_expansion_has_a_separate_witness(self):
        for a, child in [(0x14c28c0, 0x1534720), (0x475b9e0, 0x475b740), (0x5d00a30, 0x5d01af0)]:
            self.assertEqual([e['callee'] for e in self.records[a]['edges'] if 'callee' in e],
                             [child, child])
        inline = self.records[0x475b740]['edges']
        self.assertEqual([e['callee'] for e in inline if 'callee' in e], [0x5bacbc0]*3)
        for via in (0x14c2870, 0x5d00d70):
            self.assertEqual(self.records[via]['edges'][0]['callee'], 0x5bacbc0)

    def test_unwind_instructions_and_padding(self):
        checked = [r for r in self.records.values() if 'unwind' in r]
        self.assertEqual(len(checked), 51)
        changed = [r for r in checked if r['unwind']['placed_fde'] != r['unwind']['target_fde']]
        self.assertEqual([r['role'] for r in changed].count('Utf8Error'), 6)
        self.assertEqual([r['role'] for r in changed].count('Length'), 2)
        self.assertEqual(len(changed), 8)
        for r in changed:
            u = r['unwind']
            self.assertEqual(u['extra_compiler_nops'], 4)
            self.assertEqual(u['placed_fde'][8:], u['target_fde'][8:] + '00000000')
        a = 0x16a2490
        t = self.templates['Length']
        u = self.records[a]['unwind']
        frame = dict(entry=a, range=t['size'], lsda=None, record_offset=u['fde_va'],
                     cie_record_offset=u['cie_va'], record_bytes_hex=u['target_fde'])
        cie = dict(record_offset=u['cie_va'], augmentation='zR', record_bytes_hex=t['cie'])
        for pos, reason in [(17, 'Length CFI'), (-1, 'CFI padding')]:
            template = copy(t)
            raw = bytearray.fromhex(t['fde'])
            raw[pos] ^= 1
            template['fde'] = raw.hex()
            with self.assertRaisesRegex(ValueError, reason):
                V['check_frame']('Length', a, template, frame, cie, 0)

    def test_symbol_and_got_identity(self):
        templates = deepcopy(self.templates)
        calls = [x for x in templates['Window']['fields'] if 'method' in x]
        calls[0]['symbol'] = templates['u32']['section']
        with self.assertRaisesRegex(ValueError, 'compiler symbol binding'):
            V['measure'](self.im, templates, self.code)
        im = copy(self.im)
        im.relative_map = dict(self.im.relative())
        slot = self.records[0x14c2870]['edges'][0]['address']
        self.assertEqual(im.relative_map.pop(slot), 0x5bacbc0)
        with self.assertRaisesRegex(ValueError, 'GOT relocation'):
            self.measure(im)
