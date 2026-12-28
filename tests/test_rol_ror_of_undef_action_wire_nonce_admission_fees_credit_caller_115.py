#!/usr/bin/env python3
"""ROL/ROR undefined OF in action-wire-nonce-admission / fees-credit-caller (#115).

Multi-bit rotates occur in the SipHash bodies both tools model
(action_wire_nonce_admission_115 HASHER 0x4717440, run as real bytes:
48 c1 c2 0d rol rdx,13 at 0x47174e0, 48 c1 c1 10 rol rcx,16 at
0x47174ea, 48 c1 c0 20 rol rax,32 at 0x47174f1;
fees_credit_caller_115 hash_a 0x4717440 / hash_b 0x47172c0, the same
rol rdx,13 / rol rcx,16 / rol rax,32 sequence at 0x47174e0/0x47174ea/
0x47174f1 and 0x4717368/0x4717372/0x4717379).
For ROL/ROR, CF is the last bit rotated and OF is defined only for a
count of 1; for a multi-bit rotate OF is undefined (Intel SDM), and
SF/ZF/PF are not affected. Both interpreters set CF and left OF stale
for count > 1, so a later jo/jl/setcc/cmov silently consumed an
invented flag value.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import action_wire_nonce_admission_115 as nonce  # noqa: E402
import fees_credit_caller_115 as fees  # noqa: E402

MODULES = (nonce, fees)


def run(mod, hexbytes, rax=0x8000000000000001):
    machine = mod.Machine(None)
    machine.regs[mod.RAX] = rax
    machine.of = True   # stale value a multi-bit rotate must not keep
    machine.sf = machine.zf = machine.pf = True
    row = mod.decode(
        lambda va, n: bytes.fromhex(hexbytes).ljust(16, b"\x90")[:n], 0x1000)
    machine.step(row)
    return machine


class RolRorOfUndef(unittest.TestCase):
    def test_multi_bit_rol_ror_poison_of_both(self):
        for mod in MODULES:
            m = run(mod, "48c1c00d")  # rol rax,13
            self.assertEqual(m.regs[mod.RAX], 0x3000, mod.__name__)
            self.assertIs(m.cf, False, mod.__name__)  # last bit rotated
            self.assertIsNone(m.of, mod.__name__)
            # SF/ZF/PF are not affected by rotates
            self.assertIs(m.sf, True, mod.__name__)
            self.assertIs(m.zf, True, mod.__name__)
            self.assertIs(m.pf, True, mod.__name__)
            m = run(mod, "48c1c80d")  # ror rax,13
            self.assertIsNone(m.of, mod.__name__)
            self.assertIs(m.cf, False, mod.__name__)
            m = run(mod, "c1c00d", rax=0x80000001)  # rol eax,13 (32-bit)
            self.assertIsNone(m.of, mod.__name__)

    def test_count_one_and_zero_of_defined_both(self):
        for mod in MODULES:
            m = run(mod, "48d1c0")  # rol rax,1: OF = MSB(result) != CF
            self.assertEqual(m.regs[mod.RAX], 3, mod.__name__)
            self.assertIs(m.cf, True, mod.__name__)
            self.assertIs(m.of, True, mod.__name__)
            m = run(mod, "48c1c000")  # rol rax,0: flags untouched
            self.assertIs(m.of, True, mod.__name__)
            self.assertEqual(m.regs[mod.RAX], 0x8000000000000001,
                             mod.__name__)

    def test_condition_on_undefined_of_halts_both(self):
        for mod in MODULES:
            m = run(mod, "48c1c00d")  # rol rax,13
            # jo/jno/jl/jge/jle/jg read OF
            for code in (0, 1, 12, 13, 14, 15):
                with self.assertRaises(mod.Halt,
                                       msg="%s cc=%d" % (mod.__name__, code)):
                    m.condition(code)
            self.assertFalse(m.condition(2), mod.__name__)  # jb: CF only
            self.assertTrue(m.condition(3), mod.__name__)   # jae: CF only
            self.assertTrue(m.condition(8), mod.__name__)   # js: SF only
            self.assertTrue(m.condition(10), mod.__name__)  # jp: PF only

    def test_cmp_restores_defined_of_both(self):
        for mod in MODULES:
            m = run(mod, "48c1c00d")
            row = mod.decode(
                lambda va, n: bytes.fromhex("4839c0").ljust(16, b"\x90")[:n],
                0x1000)
            m.step(row)  # cmp rax,rax restores OF
            self.assertIs(m.of, False, mod.__name__)
            self.assertFalse(m.condition(0), mod.__name__)  # jo


if __name__ == "__main__":
    unittest.main()
