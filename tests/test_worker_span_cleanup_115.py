"""RE-001 #3906. Independent worker cleanup and unwind controls on node #115."""
from copy import copy, deepcopy
import json
from pathlib import Path
import runpy
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-node115-worker-span-cleanup'
V = runpy.run_path(str(PACKET / 'verify.py'))


class WorkerSpanCleanup(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.im = V['load_image']()
        cls.templates = json.loads((PACKET / 'templates.json').read_bytes())
        cls.expected = json.loads((PACKET / 'records.json').read_bytes())
        cls.placed = (PACKET / 'placed.bin').read_bytes()
        cls.proposal = V['predict'](cls.im, cls.templates)

    def test_all_code_and_unwind(self):
        report, placed = V['measure'](self.im, self.templates)
        self.assertEqual((report, placed), (self.expected, self.placed))
        self.assertEqual(len(placed), 4877)
        compiler = (PACKET / 'compiler.bin').read_bytes()
        self.assertEqual(compiler, V['compiler_bytes'](self.templates))
        for row in report['placements']:
            n = row['end'] - row['start']
            raw, linked = row['source_offset'], row['placed_offset']
            self.assertEqual(V['digest'](compiler[raw:raw+n]), row['source_body_sha256'])
            self.assertEqual(V['digest'](placed[linked:linked+n]), row['target_body_sha256'])
            self.assertFalse(row['unlinked']['raw_equal'])
            self.assertTrue(row['unlinked']['relocation_qualified'])
        self.assertEqual((report['operands'], report['tables'], report['table_bytes'],
                          report['call_sites']), (160, 30, 908, 131))
        by_va = {r['start']: r for r in report['placements']}
        self.assertEqual(len(by_va), 55)
        for task, span, inner in [(0x14f0160, 0x14f0200, 0x14f0990),
                                  (0x15f10f0, 0x15f3b40, 0x15f5ac0),
                                  (0x15dbdd0, 0x15dd4a0, 0x15df160)]:
            def calls(a):
                return [r['destination'] for r in by_va[a]['operands']]
            self.assertEqual(calls(task), [0x14fb5f0, 0x64df850, inner, 0x64df4c0, span,
                                           0x63f0a50, 0x64df4c0])
            self.assertEqual(calls(span), [0x64df850, inner, 0x63f0a50, 0x64df4c0])
            self.assertEqual(calls(inner), [0x64df850])
        self.assertEqual({r['unwind'].get('personality') for r in by_va.values()},
                         {None, 0x5cad7b0})

    def altered(self, addresses):
        im = copy(self.im)
        im.blob = bytearray(self.im.blob)
        for a in addresses:
            im.blob[im.offset(a)] ^= 0xff
        return im

    def test_every_measured_displacement_erased(self):
        bodies, _ = self.proposal
        fields = {a + r['offset'] + i for a, _, ops in bodies for r in ops for i in range(4)}
        self.assertEqual(len(fields), 640)
        im = self.altered([])
        for address in fields:
            im.blob[im.offset(address)] = 0xa5
        self.assertEqual(V['predict'](im, self.templates), self.proposal)
        for a, linked, _ in bodies:
            self.assertNotEqual(V['read'](im, a, len(linked)), linked)
        with self.assertRaisesRegex(ValueError, 'linked code differs'):
            V['measure'](im, self.templates)

    def test_changed_opcode_or_external_body(self):
        for a in (0x14f0990, 0x14f0200, 0x14f0160, 0x14fb5f0):
            with self.subTest(address=hex(a)), self.assertRaisesRegex(ValueError, 'template census'):
                V['search'](self.altered([a]), self.templates)
        with self.assertRaisesRegex(ValueError, 'arc'):
            V['external'](self.altered([0x5cffff0]))

    def test_wrong_span_copy_or_slot(self):
        def other(a, candidates):
            if a == 0x14f0160:
                return 0x15f3b40
            return V['successor'](a, candidates)
        with patch.dict(V['predict'].__globals__, successor=other):
            with self.assertRaisesRegex(ValueError, 'linked code differs at 0x14f0160'):
                V['measure'](self.im, self.templates)
        im = copy(self.im)
        im.relative_map = dict(self.im.relative())
        im.relative_map[0x64df850], im.relative_map[0x64df4c0] = (
            im.relative_map[0x64df4c0], im.relative_map[0x64df850])
        with self.assertRaisesRegex(ValueError, 'linked code differs'):
            V['measure'](im, self.templates)

    def test_corrupt_table_and_frame(self):
        row = next(r for r in self.expected['placements'] if r['start'] == 0x14f0200)
        with self.assertRaisesRegex(ValueError, 'LSDA bytes'):
            V['measure'](self.altered([row['unwind']['lsda_va'] + 7]), self.templates)
        with self.assertRaisesRegex(ValueError, 'FDE or CFI differs'):
            V['measure'](self.altered([row['unwind']['fde_va'] + 22]), self.templates)
        templates = deepcopy(self.templates)
        templates['149']['fields'][1]['addend'] -= 1
        with self.assertRaisesRegex(ValueError, 'invalid RELA'):
            V['measure'](self.im, templates)
