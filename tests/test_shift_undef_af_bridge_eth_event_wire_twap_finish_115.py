#!/usr/bin/env python3
"""Undefined AF after shifts in bridge-eth-event-wire / twap-finish (#115).

Shifts occur in both pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301):
bridge_eth_event_wire_115 body 0x2011090..0x2012283 has 48c1e306
(shl rbx, 6) at 0x20110d7 and 49c1ef05 (shr r15, 5) at 0x2011fcf;
twap_finish_115 body 0x5a17dd0..0x5a1818b has 48c1ea0b (shr rax, 11)
at 0x5a17f47.
For SHL/SHR/SAR (and SHLD/SHRD) with a nonzero masked count, AF is
architecturally undefined (Intel SDM); a zero count leaves every flag
unchanged and rotates do not affect AF. Both interpreters never
initialised AF in Machine and their shift handlers left any previous
AF in place, so stale/uninitialised state survived as if defined.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import bridge_eth_event_wire_115 as bole  # noqa: E402
import twap_finish_115 as oi  # noqa: E402

MODULES = (bole, oi)


def step(mod, machine, hexbytes):
    row = mod.decode(
        lambda va, n: bytes.fromhex(hexbytes).ljust(16, b"\x90")[:n], 0x1000)
    return machine.step(row)


def machine(mod, value=0x8000000000000001):
    m = mod.Machine(None)
    m.regs[mod.RAX] = value
    m.regs[mod.RBX] = 0xF0F0F0F0F0F0F0F0
    m.regs[mod.RSP] = mod.STACK_TOP - 0x100
    m.cf = m.zf = m.sf = m.of = m.pf = True
    m.af = True
    return m


class ShiftUndefAf(unittest.TestCase):
    def test_af_initialised(self):
        for mod in MODULES:
            self.assertIs(mod.Machine(None).af, False, mod.__name__)

    def test_shl_shr_sar_poison_af(self):
        for mod in MODULES:
            for code in ("48c1e003",   # shl rax, 3
                         "48c1ea0b",   # shr rax, 11 (pinned form)
                         "48c1f804"):  # sar rax, 4
                m = machine(mod)
                step(mod, m, code)
                self.assertIsNone(m.af, (mod.__name__, code))

    def test_shld_shrd_poison_af(self):
        for mod in MODULES:
            for code in ("480fa4d804",   # shld rax, rbx, 4
                         "480facd804"):  # shrd rax, rbx, 4
                m = machine(mod)
                step(mod, m, code)
                self.assertIsNone(m.af, (mod.__name__, code))

    def test_zero_count_and_rotate_keep_af(self):
        for mod in MODULES:
            m = machine(mod)
            step(mod, m, "48c1e000")  # shl rax, 0: flags unchanged
            self.assertIs(m.af, True, mod.__name__)
            m = machine(mod)
            step(mod, m, "48c1c003")  # rol rax, 3: AF not affected
            self.assertIs(m.af, True, mod.__name__)

    def test_add_cmp_define_af_after_shift(self):
        for mod in MODULES:
            m = machine(mod, value=1)
            step(mod, m, "48c1e001")       # shl rax, 1 -> af poisoned
            self.assertIsNone(m.af, mod.__name__)
            m.regs[mod.RAX] = 1
            step(mod, m, "4883c00f")       # add rax, 15: nibble carry
            self.assertIs(m.af, True, mod.__name__)
            m = machine(mod, value=0x10)
            step(mod, m, "4883f801")       # cmp rax, 1: nibble borrow
            self.assertIs(m.af, True, mod.__name__)
            m = machine(mod, value=0x11)
            step(mod, m, "4883f801")       # cmp rax, 1: no borrow
            self.assertIs(m.af, False, mod.__name__)

    def test_twap_pushf_popf_carry_af(self):
        m = machine(oi, value=0x0F)
        step(oi, m, "4883c001")       # add rax, 1: AF=1 (nibble carry)
        self.assertIs(m.af, True)
        step(oi, m, "9c")             # pushf
        self.assertTrue(m.memory.read(m.regs[oi.RSP], 8) & 0x10)
        m.af = False
        step(oi, m, "9d")             # popf restores AF from bit 4
        self.assertIs(m.af, True)

    def test_twap_pushf_halts_on_poisoned_af(self):
        m = machine(oi, value=1)
        step(oi, m, "48c1e001")       # shl rax, 1 -> AF undefined
        self.assertIsNone(m.af)
        with self.assertRaises(oi.Halt):
            step(oi, m, "9c")         # pushf must not emit AF=0

    def test_condition_halts_on_poisoned_flag(self):
        for mod in MODULES:
            m = machine(mod)
            m.of = None
            with self.assertRaises(mod.Halt, msg=mod.__name__):
                m.condition(0)   # jo reads OF
            self.assertTrue(m.condition(2))  # je reads ZF, still defined


if __name__ == "__main__":
    unittest.main()
