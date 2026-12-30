#!/usr/bin/env python3
"""Undefined AF after AND/OR/XOR/TEST in vault-split-body + RE-010 enum-variant matchers (#115).

Pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
linear decode): vault share-split body 0x44af2f0..0x44b04b6 has 77
and/or/xor/test hits (test 4885c0 @0x44af39a, and 20ca @0x44af3a6,
xor 4531ff @0x44af3b5), its deque binary search 0x45578e0..0x4557acc
has 17 (test 4885c0 @0x45578ef, xor 31c9 @0x45578ff); the PERP
visit_bytes matcher 0x2ba4e30..0x2ba5930 has 4 (test 4885f6
@0x2ba58f2, xor 31d2 @0x2ba58fe), visit_str 0x2ba5c90..0x2ba5fd4 has
24 (xor 483306 @0x2ba5cb8, or 4809c1 @0x2ba5cc3), SHORT114
visit_bytes 0x287dcb0..0x287e441 and TAG18 visit_bytes
0x286cc60..0x286cef0 have 4 each. No CVTDQ2PD (f30fe6/660fe6) in any
of these bodies. For AND/OR/XOR/TEST, OF and CF are cleared,
SF/ZF/PF are set from the result and AF is architecturally
undefined (Intel SDM). Neither evaluator tracked AF in its logic
path (vault-split-body inherits funding_rate115.Machine.set_logic,
the matchers keep a flags dict with no AF slot), so AF was
missing/stale as if defined. add/sub/cmp/adc/sbb define AF as the
bit-3 carry/borrow, including carry-in.
"""
import inspect
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import re010_enum_variant_matchers_115 as matchers  # noqa: E402
import vault_split_body115 as vault  # noqa: E402


def vault_machine():
    m = vault.Machine.__new__(vault.Machine)
    m.af = False
    m.cf = m.zf = m.sf = m.of = m.pf = False
    return m


def matcher_machine():
    m = matchers.Machine.__new__(matchers.Machine)
    m.flags = dict(z=0, c=0, s=0, o=0, p=0, a=0)
    return m


class LogicUndefAf(unittest.TestCase):
    def test_af_initialised(self):
        self.assertIn("self.af = False", inspect.getsource(vault.Machine.__init__))
        self.assertIn("a=0", inspect.getsource(matchers.Machine.run))

    def test_vault_logic_poisons_af(self):
        m = vault_machine()
        m.add_sub(0x0F, 1, 0, 8, False)
        self.assertIs(m.af, True)
        m.set_logic(0, 8)
        self.assertIsNone(m.af)
        self.assertFalse(m.cf)
        self.assertFalse(m.of)
        self.assertTrue(m.zf)

    def test_vault_add_sub_define_af(self):
        m = vault_machine()
        m.add_sub(0x0F, 1, 0, 8, False)
        self.assertIs(m.af, True)
        m.add_sub(0x01, 1, 0, 8, False)
        self.assertIs(m.af, False)
        m.add_sub(0x10, 1, 0, 8, True)
        self.assertIs(m.af, True)
        m.add_sub(0x11, 1, 0, 8, True)
        self.assertIs(m.af, False)
        # carry-in counts towards the bit-3 carry/borrow (adc/sbb)
        m.add_sub(0x0F, 0, 1, 8, False)
        self.assertIs(m.af, True)
        m.add_sub(0x10, 0, 1, 8, True)
        self.assertIs(m.af, True)

    def test_matcher_logic_poisons_af(self):
        m = matcher_machine()
        m.setf(64, 0x10, 0x0F, 1, 'add')
        self.assertEqual(m.flags['a'], 1)
        m.setf(64, 0)
        self.assertIsNone(m.flags['a'])
        self.assertEqual(m.flags['c'], 0)
        self.assertEqual(m.flags['o'], 0)
        self.assertEqual(m.flags['z'], 1)

    def test_matcher_add_sub_define_af(self):
        m = matcher_machine()
        m.setf(64, 0x10, 0x0F, 1, 'add')
        self.assertEqual(m.flags['a'], 1)
        m.setf(64, 2, 0x01, 1, 'add')
        self.assertEqual(m.flags['a'], 0)
        m.setf(64, 0x0F, 0x10, 1, 'sub')
        self.assertEqual(m.flags['a'], 1)
        m.setf(64, 0x10, 0x11, 1, 'sub')
        self.assertEqual(m.flags['a'], 0)


if __name__ == "__main__":
    unittest.main()
