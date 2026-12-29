#!/usr/bin/env python3
"""Undefined AF after shifts in order-band-gates / order-price-shape (#115).

Shifts occur in both pinned bodies (hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301):
order_band_gates_115 body 0x3c0f840..0x3c0fb01 has 48c1e205
(shl rdx, 5) at 0x3c0f85f; order_price_shape_115 body
0x5a21510..0x5a21ed0 has 49c1ee0b (shr r14, 11) at 0x5a21589,
48c1e105 (shl rcx, 5) at 0x5a21669 and 48c1f93f (sar rcx, 63)
at 0x5a21860.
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
import order_band_gates_115 as band  # noqa: E402
import order_price_shape_115 as shape  # noqa: E402

MODULES = (band, shape)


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

    def test_band_lahf_sahf_carry_af(self):
        m = machine(band, value=0x0F)
        step(band, m, "4883c001")       # add rax, 1: AF=1
        self.assertIs(m.af, True)
        step(band, m, "9f")             # lahf
        self.assertTrue(m.regs[band.RAX] >> 8 & 0x10)
        m.af = False
        step(band, m, "9e")             # sahf restores AF from AH bit 4
        self.assertIs(m.af, True)

    def test_band_lahf_halts_on_poisoned_af(self):
        m = machine(band, value=1)
        step(band, m, "48c1e001")       # shl rax, 1 -> AF undefined
        self.assertIsNone(m.af)
        with self.assertRaises(band.Halt):
            step(band, m, "9f")         # lahf must not emit AF=0

    def test_shape_pushf_popf_carry_af(self):
        # shape has no lahf/sahf; pushf/popf is its AF image path.
        m = machine(shape, value=0x0F)
        step(shape, m, "4883c001")      # add rax, 1: AF=1
        self.assertIs(m.af, True)
        step(shape, m, "9c")            # pushf
        self.assertTrue(m.memory.read(m.regs[shape.RSP], 8) & 0x10)
        m.af = False
        step(shape, m, "9d")            # popf restores AF from bit 4
        self.assertIs(m.af, True)
        m = machine(shape, value=1)
        step(shape, m, "48c1e001")      # shl rax, 1 -> AF undefined
        with self.assertRaises(shape.Halt):
            step(shape, m, "9c")        # pushf must not emit AF=0

    def test_shift_of_undefined_unless_count_one(self):
        for mod in MODULES:
            for code in ("48c1e005",    # shl rax, 5
                         "48c1e805",    # shr rax, 5
                         "48c1f805",    # sar rax, 5
                         "480fa4d804",  # shld rax, rbx, 4
                         "480fadd8"):   # shrd rax, rbx, cl (cl=4)
                m = machine(mod)
                m.regs[mod.RCX] = 4
                step(mod, m, code)
                self.assertIsNone(m.of, (mod.__name__, code))
                with self.assertRaises(mod.Halt, msg=mod.__name__):
                    m.condition(0)      # jo reads undefined OF
            for code in ("48c1e001", "480fa4d801"):  # count 1: OF defined
                m = machine(mod, value=0x4000000000000000)
                step(mod, m, code)
                self.assertIsNotNone(m.of, (mod.__name__, code))
            m = machine(mod)            # count 0: flags unchanged
            step(mod, m, "48c1e000")
            self.assertIs(m.of, True, mod.__name__)

    def test_condition_halts_on_poisoned_flag(self):
        for mod in MODULES:
            m = machine(mod)
            m.of = None
            with self.assertRaises(mod.Halt, msg=mod.__name__):
                m.condition(0)   # jo reads OF
            self.assertTrue(m.condition(2))  # je reads ZF, still defined


if __name__ == "__main__":
    unittest.main()
