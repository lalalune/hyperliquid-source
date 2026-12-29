#!/usr/bin/env python3
"""TZCNT undefined flags in staking-membership-request / staking-validator-snapshot (#115).

TZCNT occurs in the pinned status-drop body both tools interpret
(0x36dae30..0x36db17a: f3 48 0f bc c8 tzcnt rcx, rax at 0x36db105
and 0x36db146; pinned hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).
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
import staking_membership_request115 as membership  # noqa: E402
import staking_validator_snapshot115 as vsnapshot  # noqa: E402

# (module, pinned tzcnt bytes, source reg, dest reg, width bits)
CASES = (
    (membership, bytes.fromhex("f3480fbcc8"), membership.RAX, membership.RCX, 64),
    (vsnapshot, bytes.fromhex("f3480fbcc8"), vsnapshot.RAX, vsnapshot.RCX, 64),
)
UNDEF = ("of", "sf", "af", "pf")


def step(mod, machine, hexbytes):
    row = mod.decode(
        lambda va, n: bytes.fromhex(hexbytes).ljust(16, b"\x90")[:n], 0x1000)
    return machine.step(row)


def run_tzcnt(case, value):
    mod, code, src, dst, bits = case
    machine = mod.Machine(None)
    machine.regs[src] = value
    machine.regs[mod.RSP] = mod.STACK_TOP - 0x100
    for flag in UNDEF + ("cf", "zf"):
        setattr(machine, flag, True)
    row = mod.decode(lambda va, n: code.ljust(16, b"\x90")[:n], 0x1000)
    machine.step(row)
    return machine


class TzcntUndefFlags(unittest.TestCase):
    def test_cf_zf_defined_undef_flags_poisoned_both(self):
        for case in CASES:
            mod, _, _, dst, bits = case
            m = run_tzcnt(case, 0x10)
            self.assertEqual(m.regs[dst], 4, mod.__name__)
            self.assertFalse(m.cf, mod.__name__)
            self.assertFalse(m.zf, mod.__name__)
            for flag in UNDEF:
                self.assertIsNone(getattr(m, flag), (mod.__name__, flag))
            m = run_tzcnt(case, 0)
            self.assertEqual(m.regs[dst], bits, mod.__name__)
            self.assertTrue(m.cf, mod.__name__)
            self.assertFalse(m.zf, mod.__name__)
            for flag in UNDEF:
                self.assertIsNone(getattr(m, flag), (mod.__name__, flag))
            m = run_tzcnt(case, 1)
            self.assertFalse(m.cf, mod.__name__)
            self.assertTrue(m.zf, mod.__name__)

    def test_undef_flag_conditions_halt_defined_work_both(self):
        for case in CASES:
            mod = case[0]
            m = run_tzcnt(case, 0x10)
            self.assertFalse(m.condition(2), mod.__name__)  # jb: CF defined
            self.assertTrue(m.condition(3), mod.__name__)   # jae
            self.assertFalse(m.condition(4), mod.__name__)  # je: ZF defined
            self.assertTrue(m.condition(5), mod.__name__)   # jne
            for code in (0, 8, 10, 12, 14):  # jo/js/jp/jl/jle
                with self.assertRaises(mod.Halt,
                                       msg="%s cc=%d" % (mod.__name__, code)):
                    m.condition(code)

    def test_seto_on_undef_of_halts_both(self):
        for case in CASES:
            mod = case[0]
            m = run_tzcnt(case, 0x10)
            with self.assertRaises(mod.Halt, msg=mod.__name__):
                step(mod, m, "0f90c0")  # seto al reads OF

    def test_later_cmp_restores_defined_flags_both(self):
        for case in CASES:
            mod = case[0]
            m = run_tzcnt(case, 0x10)
            step(mod, m, "4839c0")  # cmp rax, rax
            self.assertIs(m.cf, False, mod.__name__)
            self.assertIs(m.of, False, mod.__name__)
            self.assertIs(m.sf, False, mod.__name__)
            self.assertIs(m.zf, True, mod.__name__)
            self.assertIs(m.pf, True, mod.__name__)
            self.assertIs(m.af, False, mod.__name__)  # cmp defines AF
            self.assertTrue(m.condition(4), mod.__name__)  # je


    def test_tzcnt_then_add_redefines_af_both(self):
        for case in CASES:
            mod = case[0]
            m = run_tzcnt(case, 0x10)
            self.assertIsNone(m.af, mod.__name__)
            m.regs[mod.RAX] = 0x0F
            step(mod, m, "4883c001")  # add rax, 1: nibble carry
            self.assertIs(m.af, True, mod.__name__)

    def test_tzcnt_then_pushf_halts_validator(self):
        # Only the validator-snapshot copy models pushf/popf.
        m = run_tzcnt(CASES[1], 0x10)
        with self.assertRaises(vsnapshot.Halt):
            step(vsnapshot, m, "9c")  # pushf: OF/SF/AF/PF undefined

    def test_pushf_popf_carry_af_validator(self):
        m = run_tzcnt(CASES[1], 0x10)
        m.regs[vsnapshot.RAX] = 0x0F
        step(vsnapshot, m, "4883c001")  # add rax, 1: AF=1, all defined
        self.assertIs(m.af, True)
        step(vsnapshot, m, "9c")  # pushf
        self.assertTrue(m.memory.read(m.regs[vsnapshot.RSP], 8) & 0x10)
        m.af = False
        step(vsnapshot, m, "9d")  # popf restores AF from bit 4
        self.assertIs(m.af, True)


if __name__ == "__main__":
    unittest.main()
