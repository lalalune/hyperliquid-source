#!/usr/bin/env python3
"""SHL/SHR/SAR/ROL undefined OF in bridge-eth-event-wire / consensus-signer-front (#115).

Multi-bit shifts occur in the bodies both tools model
(bridge_eth_event_wire_115 body 0x2011090: 48 c1 e3 06 shl rbx,6 at
0x20110d7, 49 c1 ef 05 shr r15,5 at 0x2011fcf;
consensus_signer_front_115 body 0x57e8970: 48 c1 e8 20 shr rax,32 at
0x57e9203, 48 c1 e0 04 shl rax,4 at 0x57e943e).
For SHL/SHR/SAR, CF/SF/ZF/PF are defined for a nonzero masked count
and OF is defined only for a count of 1; for ROL/ROR (and RCL/RCR
where modelled), CF is defined and OF is likewise defined only for
a count of 1. For a count above 1 OF is undefined (Intel SDM). Both
interpreters left an invented OF in place for count > 1 (stale after
rotates, forced False via set_logic after shifts), so a later
jo/jl/setcc/cmov silently consumed a fabricated flag value.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import bridge_eth_event_wire_115 as bridge  # noqa: E402
import consensus_signer_front_115 as consensus  # noqa: E402

MODULES = (bridge, consensus)


def run(mod, op, count, rax=1, width=8):
    machine = mod.Machine(None)
    machine.regs[0] = rax
    machine.of = True  # stale value a multi-bit shift must not preserve
    row = mod.Insn(0x1000, 4, op, ("r", 0), ("i", count), width)
    machine.step(row)
    return machine


class ShiftRotateOfUndef(unittest.TestCase):
    def test_multi_bit_shifts_poison_of_both(self):
        for mod in MODULES:
            m = run(mod, "shl", 5)
            self.assertEqual(m.regs[0], 32, mod.__name__)
            self.assertIs(m.cf, False, mod.__name__)
            self.assertIs(m.sf, False, mod.__name__)
            self.assertIs(m.zf, False, mod.__name__)
            self.assertIsNone(m.of, mod.__name__)
            m = run(mod, "shr", 57, rax=0x8000000000000000)
            self.assertEqual(m.regs[0], 0x40, mod.__name__)
            self.assertIsNone(m.of, mod.__name__)
            m = run(mod, "sar", 13, rax=0x8000000000000000)
            self.assertIsNone(m.of, mod.__name__)
            m = run(mod, "shl", 5, width=4)
            self.assertIsNone(m.of, mod.__name__)

    def test_multi_bit_rol_poisons_of_both(self):
        for mod in MODULES:
            m = run(mod, "rol", 13)
            self.assertEqual(m.regs[0], 0x2000, mod.__name__)
            self.assertIs(m.cf, False, mod.__name__)
            self.assertIsNone(m.of, mod.__name__)
            m = run(mod, "ror", 13)
            self.assertIsNone(m.of, mod.__name__)

    def test_count_one_and_zero_of_defined_both(self):
        for mod in MODULES:
            m = run(mod, "shl", 1, rax=0x4000000000000000)
            self.assertIs(m.cf, False, mod.__name__)
            self.assertIs(m.of, True, mod.__name__)
            m = run(mod, "shr", 1, rax=0x8000000000000000)
            self.assertIs(m.of, True, mod.__name__)
            m = run(mod, "sar", 1, rax=0x8000000000000000)
            self.assertIs(m.of, False, mod.__name__)
            m = run(mod, "rol", 1, rax=0x8000000000000000)
            self.assertIs(m.cf, True, mod.__name__)
            self.assertIs(m.of, True, mod.__name__)
            m = run(mod, "shl", 0, rax=7)
            self.assertIs(m.of, True, mod.__name__)
            self.assertEqual(m.regs[0], 7, mod.__name__)

    def test_condition_on_undefined_of_raises_both(self):
        for mod in MODULES:
            m = run(mod, "shl", 5)
            for code in (0, 1, 12, 13, 14, 15):  # o/no/l/ge/le/g
                with self.assertRaises(mod.Halt,
                                       msg="%s cc=%d" % (mod.__name__, code)):
                    m.condition(code)
            self.assertFalse(m.condition(2), mod.__name__)   # b: CF only
            self.assertTrue(m.condition(3), mod.__name__)    # ae: CF only
            self.assertFalse(m.condition(8), mod.__name__)   # s: SF only
            self.assertTrue(m.condition(11), mod.__name__)   # np: PF only


if __name__ == "__main__":
    unittest.main()
