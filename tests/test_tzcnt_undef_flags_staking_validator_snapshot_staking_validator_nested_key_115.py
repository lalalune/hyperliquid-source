#!/usr/bin/env python3
"""TZCNT undefined flags in staking-validator-snapshot / staking-validator-nested-key (#115).

TZCNT occurs in the pinned body shared by both tools (0x36dae30:
f3 48 0f bc c8 tzcnt rcx, rax at 0x36db105 and 0x36db146; pinned
hl-node sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).
TZCNT defines only CF (source == 0) and ZF (count == 0); OF, SF, AF
and PF are undefined (Intel SDM). Both interpreters set CF/ZF and
left the other flags holding the previous instruction's values (AF
was not even initialised), so a later jo/js/jp/jl/setcc/cmov silently
consumed stale state as if it were defined.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_validator_snapshot115 as snapshot  # noqa: E402
import staking_validator_nested_key115 as nested  # noqa: E402

MODULES = (snapshot, nested)
TZCNT_RCX_RAX = bytes.fromhex("f3480fbcc8")  # pinned tzcnt bytes
UNDEF = ("of", "sf", "af", "pf")


def step(mod, machine, hexbytes):
    row = mod.decode(
        lambda va, n: bytes.fromhex(hexbytes).ljust(16, b"\x90")[:n], 0x1000)
    return machine.step(row)


def run_tzcnt(mod, value):
    machine = mod.Machine(None)
    machine.regs[mod.RAX] = value
    machine.regs[mod.RSP] = mod.STACK_TOP - 0x100
    for flag in UNDEF + ("cf", "zf"):
        setattr(machine, flag, True)
    row = mod.decode(lambda va, n: TZCNT_RCX_RAX.ljust(16, b"\x90")[:n], 0x1000)
    machine.step(row)
    return machine


class TzcntUndefFlags(unittest.TestCase):
    def test_cf_zf_defined_undef_flags_poisoned_both(self):
        for mod in MODULES:
            m = run_tzcnt(mod, 0x10)
            self.assertEqual(m.regs[mod.RCX], 4, mod.__name__)
            self.assertFalse(m.cf, mod.__name__)
            self.assertFalse(m.zf, mod.__name__)
            for flag in UNDEF:
                self.assertIsNone(getattr(m, flag), (mod.__name__, flag))
            m = run_tzcnt(mod, 0)
            self.assertEqual(m.regs[mod.RCX], 64, mod.__name__)
            self.assertTrue(m.cf, mod.__name__)
            self.assertFalse(m.zf, mod.__name__)
            for flag in UNDEF:
                self.assertIsNone(getattr(m, flag), (mod.__name__, flag))
            m = run_tzcnt(mod, 1)
            self.assertFalse(m.cf, mod.__name__)
            self.assertTrue(m.zf, mod.__name__)

    def test_undef_flag_conditions_halt_defined_work_both(self):
        for mod in MODULES:
            m = run_tzcnt(mod, 0x10)
            self.assertFalse(m.condition(2), mod.__name__)  # jb: CF defined
            self.assertTrue(m.condition(3), mod.__name__)   # jae
            self.assertFalse(m.condition(4), mod.__name__)  # je: ZF defined
            self.assertTrue(m.condition(5), mod.__name__)   # jne
            for code in (0, 8, 10, 12, 14):  # jo/js/jp/jl/jle
                with self.assertRaises(mod.Halt,
                                       msg="%s cc=%d" % (mod.__name__, code)):
                    m.condition(code)

    def test_seto_on_undef_of_halts_both(self):
        for mod in MODULES:
            m = run_tzcnt(mod, 0x10)
            with self.assertRaises(mod.Halt, msg=mod.__name__):
                step(mod, m, "0f90c0")  # seto al reads OF

    def test_later_cmp_restores_defined_flags_both(self):
        for mod in MODULES:
            m = run_tzcnt(mod, 0x10)
            step(mod, m, "4839c0")  # cmp rax, rax
            self.assertIs(m.cf, False, mod.__name__)
            self.assertIs(m.of, False, mod.__name__)
            self.assertIs(m.sf, False, mod.__name__)
            self.assertIs(m.zf, True, mod.__name__)
            self.assertIs(m.pf, True, mod.__name__)
            self.assertTrue(m.condition(4), mod.__name__)  # je

    def test_pushf_after_tzcnt_halts_and_af_roundtrips_both(self):
        for mod in MODULES:
            m = run_tzcnt(mod, 0x10)  # OF/SF/AF/PF poisoned
            with self.assertRaises(mod.Halt, msg=mod.__name__):
                step(mod, m, "9c")  # pushf reads the poisoned flags
            m = mod.Machine(None)
            m.regs[mod.RSP] = mod.STACK_TOP - 0x100
            m.af = True
            step(mod, m, "9c")  # pushf carries AF in bit 4
            self.assertTrue(m.memory.read(m.regs[mod.RSP], 8) & 0x10,
                            mod.__name__)
            m.af = False
            step(mod, m, "9d")  # popf restores AF
            self.assertIs(m.af, True, mod.__name__)


if __name__ == "__main__":
    unittest.main()
