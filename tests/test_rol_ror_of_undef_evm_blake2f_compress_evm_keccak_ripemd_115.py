#!/usr/bin/env python3
"""ROL/ROR undefined OF in evm-blake2f-compress / evm-keccak-ripemd (#115).

Multi-bit rotates occur in the pinned bodies of both tools
(evm_blake2f_compress115 COMPRESS 0x5c38870: 49 c1 c4 20
rol r12, 0x20 at 0x5c38a58; evm_keccak_ripemd_115 RIPEMD
0x5c3ce60: c1 c0 0b rol eax, 0xb at 0x5c3cea9). For ROL/ROR the
OF flag is defined only when the masked count is 1; for a count
above 1 OF is undefined (Intel SDM), while CF holds the last bit
rotated and SF/ZF/AF/PF are unaffected. Both interpreters set CF
(and OF for count 1) but left OF holding the previous
instruction's value for multi-bit rotates, so a later
jo/jl/setcc/cmov silently consumed stale state as if defined.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import evm_blake2f_compress115 as blake2f  # noqa: E402
import evm_keccak_ripemd_115 as keccak  # noqa: E402

MODULES = (blake2f, keccak)


class StubImage:
    blob = b""

    def relative(self):
        return {}


def step(mod, machine, hexbytes):
    row = mod.decode(
        lambda va, n: bytes.fromhex(hexbytes).ljust(16, b"\x90")[:n], 0x1000)
    return machine.step(row)


def run_rotate(mod, hexbytes, value=0x12345678):
    machine = mod.Machine(StubImage())
    machine.regs[mod.RAX] = value
    machine.regs[mod.RSP] = mod.STACK_TOP - 0x100
    machine.of = machine.sf = machine.zf = machine.pf = True
    machine.cf = False
    step(mod, machine, hexbytes)
    return machine


class RolRorOfUndef(unittest.TestCase):
    def test_multi_bit_rotate_poisons_of_preserves_rest_both(self):
        for mod in MODULES:
            m = run_rotate(mod, "c1c00b")  # rol eax, 0xb (pinned bytes)
            self.assertEqual(m.regs[mod.RAX] & 0xFFFFFFFF, 0xA2B3C091,
                             mod.__name__)
            self.assertTrue(m.cf, mod.__name__)  # last bit rotated
            self.assertIsNone(m.of, mod.__name__)
            # SF/ZF/PF are unaffected by rotates and stay as set.
            self.assertTrue(m.sf and m.zf and m.pf, mod.__name__)
            m = run_rotate(mod, "c1c80b")  # ror eax, 0xb
            self.assertIsNone(m.of, mod.__name__)
            self.assertTrue(m.sf and m.zf and m.pf, mod.__name__)

    def test_undef_of_conditions_halt_defined_work_both(self):
        for mod in MODULES:
            m = run_rotate(mod, "c1c00b")
            self.assertTrue(m.condition(2), mod.__name__)   # jb: CF defined
            self.assertTrue(m.condition(4), mod.__name__)   # je: ZF kept
            self.assertTrue(m.condition(8), mod.__name__)   # js: SF kept
            self.assertTrue(m.condition(10), mod.__name__)  # jp: PF kept
            for code in (0, 12, 14):  # jo/jl/jle read OF
                with self.assertRaises(mod.Halt,
                                       msg="%s cc=%d" % (mod.__name__, code)):
                    m.condition(code)

    def test_seto_halts_count_one_and_zero_defined_both(self):
        for mod in MODULES:
            m = run_rotate(mod, "c1c00b")
            with self.assertRaises(mod.Halt, msg=mod.__name__):
                step(mod, m, "0f90c0")  # seto al reads OF
            m = run_rotate(mod, "c1c001", 0x40000000)  # rol eax, 1
            self.assertEqual(m.regs[mod.RAX] & 0xFFFFFFFF, 0x80000000,
                             mod.__name__)
            self.assertFalse(m.cf, mod.__name__)
            self.assertTrue(m.of, mod.__name__)  # defined for count 1
            m = run_rotate(mod, "c1c000")  # rol eax, 0: flags unchanged
            self.assertTrue(m.of, mod.__name__)
            self.assertFalse(m.cf, mod.__name__)

    def test_later_cmp_restores_defined_flags_both(self):
        for mod in MODULES:
            m = run_rotate(mod, "c1c00b")
            step(mod, m, "4839c0")  # cmp rax, rax
            self.assertIs(m.of, False, mod.__name__)
            self.assertIs(m.cf, False, mod.__name__)
            self.assertFalse(m.condition(0), mod.__name__)  # jno path works


if __name__ == "__main__":
    unittest.main()
