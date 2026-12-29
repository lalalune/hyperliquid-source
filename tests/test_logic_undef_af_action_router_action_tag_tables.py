#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in action-router/action-tag-tables (#115).

Logic/test ops occur in the pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
linear decode): the router body 0x2bda7c0..0x2bdb225 has 84c0
(test al,al) at 0x2bda810, and the action-tag classifier
0x36c30f0..0x36c3175 has 31c0 (xor eax,eax) at 0x36c3103 and
0x36c3132 plus 4885c9 (test rcx,rcx) at 0x36c315d. For
AND/OR/XOR/TEST, OF and CF are cleared, SF/ZF/PF are set from the
result and AF is architecturally undefined (Intel SDM). Both
interpreters tracked cf/zf/sf/of/pf but no AF at all, and neither
initialised AF nor poisoned it on the logic/test paths, so AF was
missing/stale as if defined. adc/sbb with an unknown carry-in must
likewise poison AF instead of leaving the previous value behind.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import action_router_115 as router  # noqa: E402
import action_tag_tables_115 as tag  # noqa: E402


def make_router():
    return router.Emu(None, 0, False, [], (0x10000, 0x20000, 0x30000, 0x40000))


class ActionRouterLogicUndefAf(unittest.TestCase):
    def test_af_initialised(self):
        self.assertIs(make_router().af, False)

    def test_logic_poison_af(self):
        m = make_router()
        m.alu('add', 0xF, 1, 4)
        self.assertIs(m.af, True)
        for op in ('and', 'or', 'xor'):
            m.alu('add', 0xF, 1, 4)
            m.alu(op, 0xFF, 0x0F, 4)
            self.assertIsNone(m.af, op)

    def test_add_sub_define_af(self):
        m = make_router()
        m.addflags(0xE, 1, 4)
        self.assertIs(m.af, False)
        m.cmpflags(0x10, 1, 4)
        self.assertIs(m.af, True)
        m.alu('sub', 0x11, 1, 4)
        self.assertIs(m.af, False)

    def test_adc_sbb_unknown_carry_poison_af(self):
        m = make_router()
        m.alu('add', 0xF, 1, 4)
        self.assertIs(m.af, True)
        m.cf = None
        m.alu('adc', 0xE, 0, 4)
        self.assertIsNone(m.af)
        m.cf = None
        m.alu('sbb', 0x10, 0, 4)
        self.assertIsNone(m.af)
        m.cf = True
        m.alu('adc', 0xF, 0, 4)
        self.assertIs(m.af, True)


class ActionTagTablesLogicUndefAf(unittest.TestCase):
    def test_af_initialised(self):
        self.assertEqual(tag.Emu(None).af, 0)

    def test_add_sub_define_af(self):
        m = tag.Emu(None)
        m.flags_add(0xF, 1, 4)
        self.assertEqual(m.af, 1)
        m.flags_add(0xE, 1, 4)
        self.assertEqual(m.af, 0)
        m.flags_sub(0x10, 1, 4)
        self.assertEqual(m.af, 1)
        m.flags_sub(0x11, 1, 4)
        self.assertEqual(m.af, 0)


if __name__ == "__main__":
    unittest.main()
