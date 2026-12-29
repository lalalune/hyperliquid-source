#!/usr/bin/env python3
"""AND/OR/XOR/TEST undefined AF in staking-snapshot-members / -membership-request (#115).

Logic ops occur in the pinned bodies of both tools
(staking_snapshot_members115 BY_ADDRESS 0x36ca5b0: 48 85 d2
test rdx,rdx at 0x36ca5de and 45 31 c0 xor r8d,r8d at 0x36ca602;
staking_membership_request115 body 0x2c54de0: 84 c0 test al,al at
0x2c54e86 and 45 31 ed xor r13d,r13d at 0x2c54e8f).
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
import staking_membership_request115 as membership  # noqa: E402
import staking_snapshot_members115 as snapshot  # noqa: E402

MODULES = (snapshot, membership)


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

    def test_muldiv_poison_af_pf_both(self):
        # AF and PF are both undefined after mul/imul/div (Intel SDM).
        for mod in MODULES:
            for op in ("mul", "imul1", "imul2", "imul3", "div"):
                m = mod.Machine(None)
                m.regs[0] = 42
                m.regs[1] = 7
                m.af = m.pf = True  # stale defined values
                if op == "imul3":
                    m.step(mod.Insn(0x1000, 4, op, ("r", 0), ("r", 1), 8, target=3))
                elif op == "imul2":
                    m.step(mod.Insn(0x1000, 3, op, ("r", 0), ("r", 1), 8))
                else:
                    m.step(mod.Insn(0x1000, 3, op, ("r", 1), None, 8))
                self.assertIsNone(m.af, (mod.__name__, op))
                self.assertIsNone(m.pf, (mod.__name__, op))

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
