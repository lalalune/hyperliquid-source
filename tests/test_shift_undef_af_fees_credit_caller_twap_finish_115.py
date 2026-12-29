#!/usr/bin/env python3
"""Undefined AF/OF after shifts in fees-credit-caller / twap-finish (#115).

Shifts occur in both pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301):
fees_credit_caller_115 body 0x3c10000..0x3c1128e has 48c1e505
(shl rbp, 5) at 0x3c10052 and 49c1eb02 (shr r11, 2) at 0x3c102eb;
twap_finish_115 bodies 0x5a17dd0..0x5a1818b and 0x5a18190..0x5a1854b
each have 48c1ea0b (shr rdx, 11).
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
import fees_credit_caller_115 as fees  # noqa: E402
import twap_finish_115 as twap  # noqa: E402

MODULES = (fees, twap)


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
            for code in ("48c1e205",   # shl rdx, 5 (pinned form, band)
                         "48c1e003",   # shl rax, 3
                         "48c1ea0b",   # shr rax, 11
                         "48c1f804"):  # sar rax, 4
                m = machine(mod)
                m.regs[mod.RDX] = 0x1234
                step(mod, m, code)
                self.assertIsNone(m.af, (mod.__name__, code))

    def test_shld_shrd_poison_af(self):
        for mod in MODULES:
            for code in ("480fa4d804",   # shld rax, rbx, 4
                         "480fadd8"):   # shrd rax, rbx, cl (cl=4)
                m = machine(mod)
                m.regs[mod.RCX] = 4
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

    def test_shl_shr_sar_poison_of_count_above_one(self):
        # OF is defined only for a masked count of 1; above that it
        # is undefined and must not read as cleared (set_logic) or
        # as the previous instruction's OF.
        for mod in MODULES:
            for code in ("48c1e205",   # shl rdx, 5 (pinned form)
                         "48c1e003",   # shl rax, 3
                         "48c1ea0b",   # shr rax, 11 (pinned form)
                         "48c1f804"):  # sar rax, 4
                m = machine(mod)
                m.regs[mod.RDX] = 0x1234
                step(mod, m, code)
                self.assertIsNone(m.of, (mod.__name__, code))
                with self.assertRaises(mod.Halt, msg=(mod.__name__, code)):
                    m.condition(0)   # jo must not consume undefined OF

    def test_shld_shrd_poison_of_count_above_one(self):
        for mod in MODULES:
            for code in ("480fa4d804",   # shld rax, rbx, 4
                         "480facd804",   # shrd rax, rbx, 4
                         "480fadd8"):    # shrd rax, rbx, cl (cl=4)
                m = machine(mod)
                m.regs[mod.RCX] = 4
                step(mod, m, code)
                self.assertIsNone(m.of, (mod.__name__, code))
                with self.assertRaises(mod.Halt, msg=(mod.__name__, code)):
                    m.condition(0)   # jo must not consume stale OF

    def test_count_one_defines_of_masked_zero_keeps_it(self):
        for mod in MODULES:
            for code in ("48c1e001",       # shl rax, 1
                         "48c1e801",       # shr rax, 1
                         "48c1f801",       # sar rax, 1
                         "480fa4d801",     # shld rax, rbx, 1
                         "480facd801"):    # shrd rax, rbx, 1
                m = machine(mod)
                step(mod, m, code)
                self.assertIsInstance(m.of, bool, (mod.__name__, code))
            for code in ("48c1e000",       # shl rax, 0
                         "48c1e040",       # shl rax, 64: masked to 0
                         "480fa4d800"):    # shld rax, rbx, 0
                m = machine(mod)
                step(mod, m, code)
                self.assertIs(m.of, True, (mod.__name__, code))
                self.assertIs(m.af, True, (mod.__name__, code))

    def test_pushf_popf_af_bit4_twap(self):
        # Only twap_finish_115 models pushf/popf; AF is bit 4 and a
        # poisoned AF/OF must halt pushf instead of pushing a bit.
        m = machine(twap)
        m.of = False
        step(twap, m, "9c")                # pushf, af=True preset
        pushed = m.memory.read(m.regs[twap.RSP], 8)
        self.assertTrue(pushed & 0x10)     # AF
        self.assertFalse(pushed & 0x800)   # OF
        m.af = m.of = None
        step(twap, m, "9d")                # popf restores both
        self.assertIs(m.af, True)
        self.assertIs(m.of, False)
        for flag in ("af", "of"):
            m = machine(twap)
            setattr(m, flag, None)
            with self.assertRaises(twap.Halt, msg=flag):
                step(twap, m, "9c")

    def test_condition_halts_on_poisoned_flag(self):
        for mod in MODULES:
            m = machine(mod)
            m.of = None
            with self.assertRaises(mod.Halt, msg=mod.__name__):
                m.condition(0)   # jo reads OF
            self.assertTrue(m.condition(2))  # je reads ZF, still defined


if __name__ == "__main__":
    unittest.main()
