"""Exact-shape checks for priority-prefix dl-route operands."""
from pathlib import Path
import sys
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import priority_prefix_dl_route_static as subject


class ExactShapeTests(unittest.TestCase):
    def test_inexact_shapes_refused(self):
        class LyingBytes(bytes): pass
        class AliasStr(str): pass
        class AliasDict(dict): pass
        m = subject
        spec = {'fde': (0, 1, 'x'), 'entry': 'e', 'parent': 'p', 'alt': 'a'}
        for make in (lambda: m.read(LyingBytes(b'x'), 0, 1),
                     lambda: m.read(b'x', True, 1),
                     lambda: m.read(b'x', 0, 1.0),
                     lambda: m.relocations(LyingBytes(b'x')),
                     lambda: m.branch_census(b'x', (1,)),
                     lambda: m.branch_census(b'x', [True]),
                     lambda: m.branch_census(LyingBytes(b'x'), [1]),
                     lambda: m._pin(LyingBytes(b'x'), 0, '78', 'w', 'who'),
                     lambda: m._pin(b'x', True, '78', 'w', 'who'),
                     lambda: m._pin(b'x', 0, AliasStr('78'), 'w', 'who'),
                     lambda: m._pin(b'x', 0, '78', AliasStr('w'), 'who'),
                     lambda: m._disp(LyingBytes(b'\x01\x00\x00\x00'), 0),
                     lambda: m._disp(b'\x01\x00\x00\x00', 0.0),
                     lambda: m.caller_boundary(b'x', AliasStr('k'), spec, {}),
                     lambda: m.caller_boundary(b'x', 'k', AliasDict(spec), {}),
                     lambda: m.caller_boundary(b'x', 'k', dict(spec, fde=[0, 1, 'x']), {}),
                     lambda: m.caller_boundary(b'x', 'k', dict(spec, fde=(True, 1, 'x')), {}),
                     lambda: m.caller_boundary(b'x', 'k', spec, AliasDict()),
                     lambda: m.parent_wiring(b'x', 'k', {'fde': (0, 1, 'x'), 'caller': 'c', 'sites': (1,)}),
                     lambda: m.parent_wiring(b'x', 'k', {'fde': (0, 1, 'x'), 'caller': 'c', 'sites': [True]}),
                     lambda: m.alt_trace(b'x', 'k', {'fde': (0, 1), 'caller': 'c', 'helper': 'h', 'fnptr': 'f', 'data': True}),
                     lambda: m.helper_boundary(b'x', AliasStr('k'), {'fde': (0, 1, 'x')}),
                     lambda: m.fde_record(b'x', {}, AliasStr('r'), 0, 1),
                     lambda: m.fde_record(b'x', {(True, 1): {}}, 'r', 0, 1),
                     lambda: m.fde_record(b'x', {}, 'r', 0, 1, AliasStr('x')),
                     lambda: m.analyze(LyingBytes(b'x')),
                     lambda: m.branch_edges(AliasStr('x')),
                     lambda: m.generate('x', Path('y')),
                     lambda: m.generate(Path('x'), 'y')):
            with self.assertRaises((TypeError, ValueError)):
                make()
        self.assertIsNone(m._pin(b'x', 0, '78', 'w', 'who'))
        self.assertEqual(m._disp(b'\x01\x00\x00\x00', 0), 1)
        self.assertEqual(m.branch_edges(' 1000:\te8 00 00 \tjmp 2000 <x>\n'),
                         {0x2000: [0x1000]})


if __name__ == '__main__':
    unittest.main()
