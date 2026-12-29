#!/usr/bin/env python3
"""ROL/ROR/RCL/RCR undefined OF for count > 1 in funding-rate /
ripemd160-precompile (#115).

Rotates occur in both pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301):
funding_rate115 body 0x47172c0..0x4717433 has 48c1c20d rol rdx, 13
at 0x4717368; ripemd160_precompile_115 body 0x5c3ce60..0x5c3e4eb has
c1c00b rol eax, 11 at 0x5c3cea9. For ROL/ROR/RCL/RCR the OF flag is
defined only for a (masked) count of 1 and is undefined for count
> 1; count 0 leaves all flags unchanged, CF is the last bit rotated
and SF/ZF/AF/PF are not affected (Intel SDM). Both interpreters set
OF only for count == 1 and otherwise left the previous instruction's
OF in place, so a later jo/jl/seto/cmov silently consumed stale
state as if it were defined.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import funding_rate115 as funding  # noqa: E402
import ripemd160_precompile_115 as ripemd  # noqa: E402

MODULES = (funding, ripemd)


def step(mod, machine, hexbytes):
    row = mod.decode(
        lambda va, n: bytes.fromhex(hexbytes).ljust(16, b"\x90")[:n], 0x1000)
    return machine.step(row)


def machine(mod, value=0x8000000000000001):
    m = mod.Machine(None)
    m.regs[mod.RAX] = value
    m.regs[mod.RSP] = mod.STACK_TOP - 0x100
    m.cf = m.zf = m.sf = m.of = m.pf = True
    return m


class RolRorOfUndefCountGt1(unittest.TestCase):
    def test_rol_ror_count_gt1_poisons_of_keeps_cf_sf_zf_pf(self):
        for mod in MODULES:
            m = machine(mod)
            step(mod, m, "48c1c00d")  # rol rax, 13 (pinned form)
            self.assertIsNone(m.of, mod.__name__)
            self.assertIs(m.sf, True, mod.__name__)   # not affected
            self.assertIs(m.zf, True, mod.__name__)
            self.assertIs(m.pf, True, mod.__name__)
            self.assertIsInstance(m.cf, bool, mod.__name__)
            m = machine(mod)
            step(mod, m, "48c1c80d")  # ror rax, 13
            self.assertIsNone(m.of, mod.__name__)
            self.assertIsInstance(m.cf, bool, mod.__name__)

    def test_rcl_rcr_count_gt1_poisons_of(self):
        for mod in MODULES:
            for code in ("48c1d00d", "48c1d80d"):  # rcl/rcr rax, 13
                m = machine(mod)
                step(mod, m, code)
                self.assertIsNone(m.of, (mod.__name__, code))

    def test_count_one_defines_of_and_count_zero_keeps_flags(self):
        for mod in MODULES:
            m = machine(mod, 0x4000000000000000)
            step(mod, m, "48d1c0")  # rol rax, 1
            self.assertIs(m.of, True, mod.__name__)  # sign != CF
            self.assertIs(m.cf, False, mod.__name__)
            m = machine(mod)
            step(mod, m, "48c1c000")  # rol rax, 0: flags unchanged
            self.assertIs(m.of, True, mod.__name__)
            self.assertIs(m.cf, True, mod.__name__)

    def test_of_conditions_halt_after_count_gt1_defined_work(self):
        for mod in MODULES:
            m = machine(mod)
            step(mod, m, "48c1c00d")  # rol rax, 13
            for code in (0, 12, 14):  # jo/jl/jle read OF
                with self.assertRaises(mod.Halt,
                                       msg="%s cc=%d" % (mod.__name__, code)):
                    m.condition(code)
            self.assertIsInstance(m.condition(2), bool, mod.__name__)  # jb
            self.assertTrue(m.condition(4), mod.__name__)  # je: ZF kept (preset True)
            with self.assertRaises(mod.Halt, msg=mod.__name__):
                step(mod, m, "0f90c0")  # seto al reads OF

    def test_later_cmp_restores_defined_of(self):
        for mod in MODULES:
            m = machine(mod)
            step(mod, m, "48c1c00d")  # rol rax, 13
            step(mod, m, "4839c0")    # cmp rax, rax
            self.assertIs(m.of, False, mod.__name__)
            self.assertFalse(m.condition(0), mod.__name__)  # jo

    def test_pushf_after_count_gt1_halts_ripemd(self):
        # funding_rate115 does not decode pushf at all; ripemd does and
        # must Halt on the poisoned OF instead of int(None) TypeError.
        m = machine(ripemd)
        step(ripemd, m, "48c1c00d")  # rol rax, 13: OF undefined
        with self.assertRaises(ripemd.Halt):
            step(ripemd, m, "9c")  # pushf reads OF
        m = machine(ripemd, 0x4000000000000000)
        step(ripemd, m, "48d1c0")  # rol rax, 1: OF defined
        rsp = m.regs[ripemd.RSP]
        step(ripemd, m, "9c")  # pushf succeeds on defined flags
        self.assertEqual(m.regs[ripemd.RSP], rsp - 8)


if __name__ == "__main__":
    unittest.main()
