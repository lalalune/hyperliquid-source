#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in re010 action matcher/bytes tools (#115).

Logic/test ops occur in the pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
linear decode): re010_action_type_matcher_115 copies
0x2ba1af0..0x2ba2bde and 0x3662730..0x366381e have 130 and/or/xor/test
hits each (48330e xor at 0x2ba1dc4, 4809cf or at 0x2ba1dd5);
re010_action_variant_bytes_115 copies 0x2b99100..0x2b9cda4,
0x3659d20..0x365d9c4, 0x2b9cdb0..0x2ba0a62, 0x365d9d0..0x3661682 and
0x4d63870..0x4d67522 have 4 test/xor hits each (4885f6 test rsi,rsi,
31d2 xor edx,edx). No CVTDQ2PD (f30fe6/660fe6) in any of these
bodies. For AND/OR/XOR/TEST, OF and CF are cleared, SF/ZF/PF are set
from the result and AF is architecturally undefined (Intel SDM).
Both Machines tracked ZF/CF/SF/OF/PF with no AF at all, so AF was
missing/stale as if defined. add/adc/sub/sbb/cmp define AF as the
bit-3 carry/borrow including carry-in.
"""
import inspect
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import re010_action_type_matcher_115 as matcher  # noqa: E402
import re010_action_variant_bytes_115 as variant  # noqa: E402

MODS = (matcher, variant)


def machine(mod):
    m = mod.Machine.__new__(mod.Machine)
    m.r = [0] * 16
    m.x = [bytes(16)] * 16
    m.flags = dict(z=0, c=0, s=0, o=0, p=0, a=0)
    return m


def step(mod, m, op, a, b, carry=0):
    m.r[0], m.r[1] = a, b
    m.flags['c'] = carry
    ins = mod.Insn()
    ins.va, ins.size, ins.op, ins.w = 0x400000, 3, op, 32
    ins.a, ins.b, ins.raw = ('r', 0), ('r', 1), b''
    m.step(ins, 0x400003)
    return m.flags


class LogicUndefAf(unittest.TestCase):
    def test_af_initialised_in_run(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                self.assertIn("a=0", inspect.getsource(mod.Machine.run))

    def test_logic_and_test_poison_af(self):
        for mod in MODS:
            for op in ('and', 'or', 'xor', 'test'):
                with self.subTest(mod=mod.__name__, op=op):
                    m = machine(mod)
                    self.assertEqual(step(mod, m, 'add', 0x0F, 1)['a'], 1)
                    flags = step(mod, m, op, 0xFF, 0x0F)
                    self.assertIsNone(flags['a'])
                    self.assertEqual((flags['c'], flags['o']), (0, 0))

    def test_add_sub_cmp_define_af(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = machine(mod)
                self.assertEqual(step(mod, m, 'add', 0x0E, 1)['a'], 0)
                self.assertEqual(step(mod, m, 'add', 0x0F, 1)['a'], 1)
                self.assertEqual(step(mod, m, 'sub', 0x10, 1)['a'], 1)
                self.assertEqual(step(mod, m, 'sub', 0x1F, 1)['a'], 0)
                self.assertEqual(step(mod, m, 'cmp', 0x10, 1)['a'], 1)

    def test_adc_sbb_define_af_with_carry_in(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = machine(mod)
                self.assertEqual(step(mod, m, 'adc', 0x0E, 1, carry=0)['a'], 0)
                self.assertEqual(step(mod, m, 'adc', 0x0E, 1, carry=1)['a'], 1)
                self.assertEqual(step(mod, m, 'sbb', 0x10, 0, carry=0)['a'], 0)
                self.assertEqual(step(mod, m, 'sbb', 0x10, 0, carry=1)['a'], 1)

    def test_arithmetic_redefines_af_after_logic(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = machine(mod)
                self.assertIsNone(step(mod, m, 'xor', 5, 5)['a'])
                self.assertEqual(step(mod, m, 'add', 0x0F, 1)['a'], 1)


if __name__ == '__main__':
    unittest.main()
