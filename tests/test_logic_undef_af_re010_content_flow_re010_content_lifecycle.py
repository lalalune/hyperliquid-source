#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in re010 content flow/lifecycle tools (#115).

Logic/test ops occur in the pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
linear decode): the shared value-reader copies 0x17fb290..0x17fbaaa,
0x2f7f5e0..0x2f7fdfa and 0x47d2470..0x47d2c8a have 17 and/or/xor/test
hits each (4885c9 test rcx,rcx at 0x17fb2b0, 240f and al,0xf at
0x17fb2e7); map 0x21e0380..0x21e0827 and seq 0x21e1c10..0x21e1eaa
have 6 each, ext 0x21e1930..0x21e1c07 has 9, the scalar leaf
0x14b9940..0x14b9bd9 has 18, drop 0x18a33d0..0x18a358d has 7 and
utf8 0x16815e0..0x16817d7 has 12. No CVTDQ2PD (f30fe6/660fe6) in
any of these bodies. For AND/OR/XOR/TEST, OF and CF are cleared,
SF/ZF/PF are set from the result and AF is architecturally
undefined (Intel SDM). Both Machines tracked ZF/CF/SF/OF/PF with no
AF at all, so AF was missing/stale as if defined. add/sub/cmp (and
inc/dec via them) define AF as the bit-3 carry/borrow; adc/sbb are
rejected at decode in both tools.
"""
import inspect
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import re010_content_flow_115 as flow  # noqa: E402
import re010_content_lifecycle_115 as lifecycle  # noqa: E402

MODS = ((flow, flow.Machine), (lifecycle, lifecycle.World))


def machine(cls):
    m = cls.__new__(cls)
    m.r = [0] * 16
    m.x = [bytes(16)] * 16
    m.flags = dict(z=0, c=0, s=0, o=0, p=0, a=0)
    return m


def step(mod, m, op, a, b):
    m.r[0], m.r[1] = a, b
    ins = mod.Insn()
    ins.va, ins.size, ins.op, ins.w = 0x400000, 3, op, 32
    ins.a, ins.b, ins.raw = ('r', 0), ('r', 1), b''
    m.step(ins, 0x400003)
    return m.flags


class LogicUndefAf(unittest.TestCase):
    def test_af_initialised_in_setup(self):
        for mod, cls in MODS:
            with self.subTest(mod=mod.__name__):
                self.assertIn("a=0", inspect.getsource(cls.setup))

    def test_logic_and_test_poison_af(self):
        for mod, cls in MODS:
            for op in ('and', 'or', 'xor', 'test'):
                with self.subTest(mod=mod.__name__, op=op):
                    m = machine(cls)
                    self.assertEqual(step(mod, m, 'add', 0x0F, 1)['a'], 1)
                    flags = step(mod, m, op, 0xFF, 0x0F)
                    self.assertIsNone(flags['a'])
                    self.assertEqual((flags['c'], flags['o']), (0, 0))

    def test_add_sub_cmp_define_af(self):
        for mod, cls in MODS:
            with self.subTest(mod=mod.__name__):
                m = machine(cls)
                self.assertEqual(step(mod, m, 'add', 0x0E, 1)['a'], 0)
                self.assertEqual(step(mod, m, 'add', 0x0F, 1)['a'], 1)
                self.assertEqual(step(mod, m, 'sub', 0x10, 1)['a'], 1)
                self.assertEqual(step(mod, m, 'sub', 0x1F, 1)['a'], 0)
                self.assertEqual(step(mod, m, 'cmp', 0x10, 1)['a'], 1)

    def test_arithmetic_redefines_af_after_logic(self):
        for mod, cls in MODS:
            with self.subTest(mod=mod.__name__):
                m = machine(cls)
                self.assertIsNone(step(mod, m, 'xor', 5, 5)['a'])
                self.assertEqual(step(mod, m, 'add', 0x0F, 1)['a'], 1)


if __name__ == '__main__':
    unittest.main()
