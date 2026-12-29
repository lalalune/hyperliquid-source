#!/usr/bin/env python3
"""AND/OR/XOR/TEST undefined AF in risk-position-ratio / -update (#115).

Logic ops occur in the pinned bodies of both tools
(risk_position_ratio115 SUBJECT 0x446b840: 4d 85 e4 test r12,r12 at
0x446b882 and 31 c0 xor eax,eax at 0x446b8ef;
risk_position_update115 ENTRY 0x448bc30: 48 85 c9 test rcx,rcx at
0x448bc3e and 4d 85 ff test r15,r15 at 0x448bc66).
AND/OR/XOR/TEST define CF=OF=0, SF, ZF and PF; AF is undefined
(Intel SDM). Neither interpreter's set_logic ever touched AF (AF was
not even initialised), so AF silently kept a stale value -- or was
missing entirely -- instead of being poisoned as undefined. AF stays
defined for add/sub/cmp/inc/dec/neg (low-nibble carry/borrow).
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import risk_position_update115 as gate  # noqa: E402
import risk_position_ratio115 as listed  # noqa: E402

MODULES = (listed, gate)


def run(mod, op, left, right):
    m = mod.Machine(None)
    m.regs[0] = left
    m.regs[1] = right
    m.af = True  # stale defined value from a previous instruction
    m.cf = m.of = True
    if op == "neg":
        m.step(mod.Insn(0x1000, 3, op, ("r", 0), None, 8))
    else:
        m.step(mod.Insn(0x1000, 2, op, ("r", 0), ("r", 1), 8))
    return m.regs[0], m.cf, m.of, m.zf, m.sf, m.pf, m.af


class LogicUndefAf(unittest.TestCase):
    def test_logic_ops_poison_af_both(self):
        cases = [
            ("xor", 0xFF, 0xFF, 0),
            ("and", 0xF0, 0x0F, 0),
            ("or", 0xF0, 0x0F, 0xFF),
            ("test", 0xF0, 0x0F, 0xF0),  # test does not write back
        ]
        for mod in MODULES:
            for op, left, right, expected in cases:
                reg, cf, of, zf, sf, pf, af = run(mod, op, left, right)
                self.assertEqual(reg, expected, (mod.__name__, op))
                self.assertFalse(cf, (mod.__name__, op))
                self.assertFalse(of, (mod.__name__, op))
                self.assertIsNone(af, (mod.__name__, op))

    def test_defined_sf_zf_pf_both(self):
        for mod in MODULES:
            reg, cf, of, zf, sf, pf, af = run(mod, "xor", 5, 5)
            self.assertTrue(zf, mod.__name__)
            self.assertFalse(sf, mod.__name__)
            self.assertTrue(pf, mod.__name__)  # 0: even parity
            reg, cf, of, zf, sf, pf, af = run(mod, "or", 1 << 63, 0)
            self.assertTrue(sf, mod.__name__)
            self.assertFalse(zf, mod.__name__)
            self.assertIsNone(af, mod.__name__)

    def test_af_initialised_both(self):
        for mod in MODULES:
            self.assertIs(mod.Machine(None).af, False, mod.__name__)

    def test_later_cmp_add_neg_restore_defined_af_both(self):
        for mod in MODULES:
            # cmp 0x1f,0x1f: no low-nibble borrow, AF defined 0.
            self.assertIs(run(mod, "cmp", 0x1F, 0x1F)[6], False, mod.__name__)
            # add 0x0f+0x01: carry out of bit 3, AF defined 1.
            reg, cf, of, zf, sf, pf, af = run(mod, "add", 0x0F, 0x01)
            self.assertEqual(reg, 0x10, mod.__name__)
            self.assertIs(af, True, mod.__name__)
            # NEG AF is defined (borrow out of bit 3), not undefined.
            self.assertIs(run(mod, "neg", 0x01, 0)[6], True, mod.__name__)
            self.assertIs(run(mod, "neg", 0x10, 0)[6], False, mod.__name__)


if __name__ == "__main__":
    unittest.main()
