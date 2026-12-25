"""ADC/SBB in three re010 #115 x86 interpreters that modelled ADD/SUB only.

re010 enum-variant matchers, env79 variant matchers and the Action
type-name matcher each decoded ADD/SUB register and group-1 immediate
forms (the two variant matchers also accumulator forms) but rejected
every ADC/SBB encoding (10-13/18-1b, 80/81/83 /2 and /3, and 14/15/
1c/1d where accumulator forms exist), so a carry/borrow chain could
not be interpreted at all. Same gap closed for re006/re007 in #22606.
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re010_action_type_matcher_115 as action_type  # noqa: E402
import re010_enum_variant_matchers_115 as enum_matchers  # noqa: E402
import re010_env79_variant_matchers_115 as env79_matchers  # noqa: E402

MODULES = (enum_matchers, env79_matchers, action_type)
ACC_MODULES = (enum_matchers, env79_matchers)
BASE = 0x1000


class FakeImg:
    def __init__(self, code):
        self.buf = bytes(code) + b"\x90" * 16

    def read(self, va, n):
        off = va - BASE
        return self.buf[off:off + n]


def step(mod, code, regs=None, carry=0):
    ins = mod.decode(FakeImg(code), BASE)
    machine = mod.Machine.__new__(mod.Machine)
    machine.r = [0] * 16
    for reg, value in (regs or {}).items():
        machine.r[reg] = value
    machine.flags = {"z": 0, "s": 0, "c": carry, "o": 0, "p": 0}
    machine.step(ins, BASE + ins.size)
    return machine


class AdcSbbRe010Test(unittest.TestCase):
    def test_qword_register_both_directions(self):
        for mod in MODULES:
            for code in (b"\x48\x13\xc3", b"\x48\x11\xd8"):  # adc rax, rbx
                m = step(mod, code, {0: (1 << 64) - 1, 3: 0}, carry=1)
                self.assertEqual((m.r[0], m.flags["c"], m.flags["z"], m.flags["o"]),
                                 (0, 1, 1, 0))
            for code in (b"\x48\x1b\xc3", b"\x48\x19\xd8"):  # sbb rax, rbx
                m = step(mod, code, {0: 0, 3: 0}, carry=1)
                self.assertEqual((m.r[0], m.flags["c"], m.flags["s"]),
                                 ((1 << 64) - 1, 1, 1))
            m = step(mod, b"\x48\x13\xc3", {0: 5, 3: 7})
            self.assertEqual((m.r[0], m.flags["c"]), (12, 0))
            m = step(mod, b"\x48\x1b\xc3", {0: 10, 3: 3}, carry=1)
            self.assertEqual((m.r[0], m.flags["c"]), (6, 0))

    def test_byte_forms_preserve_upper_bits_and_overflow(self):
        for mod in MODULES:
            for code in (b"\x12\xc3", b"\x10\xd8"):  # adc al, bl: 0x7f+0+carry
                m = step(mod, code, {0: 0x1122334455667700 | 0x7F, 3: 0}, carry=1)
                self.assertEqual(m.r[0], 0x1122334455667700 | 0x80)
                self.assertEqual((m.flags["o"], m.flags["c"]), (1, 0))
            m = step(mod, b"\x1a\xc3", {0: 0x80, 3: 0}, carry=1)  # sbb al, bl
            self.assertEqual((m.r[0], m.flags["o"], m.flags["c"]), (0x7F, 1, 0))
            # 0 - 0xff - borrow = 0: signed 0-(-1)-1, no overflow.
            m = step(mod, b"\x1a\xc3", {0: 0, 3: 0xFF}, carry=1)
            self.assertEqual((m.r[0], m.flags["o"], m.flags["c"], m.flags["z"]),
                             (0, 0, 1, 1))

    def test_group1_immediates(self):
        for mod in MODULES:
            m = step(mod, b"\x48\x83\xd0\x00", {0: (1 << 64) - 1}, carry=1)
            self.assertEqual((m.r[0], m.flags["c"], m.flags["z"]), (0, 1, 1))
            m = step(mod, b"\x48\x83\xd8\x00", {0: 0}, carry=1)
            self.assertEqual((m.r[0], m.flags["c"]), ((1 << 64) - 1, 1))
            m = step(mod, b"\x80\xd0\xff", {0: 1}, carry=1)  # adc al, 0xff
            self.assertEqual((m.r[0], m.flags["c"]), (1, 1))
            m = step(mod, b"\x80\xd8\x01", {0: 1}, carry=1)  # sbb al, 1
            self.assertEqual((m.r[0], m.flags["c"], m.flags["s"]), (0xFF, 1, 1))
            m = step(mod, b"\x81\xd0\xff\xff\xff\xff", {0: (1 << 64) - 1})
            self.assertEqual((m.r[0], m.flags["c"]), (0xFFFFFFFE, 1))
            m = step(mod, b"\x48\x81\xd8\xff\xff\xff\xff", {0: 5}, carry=1)
            self.assertEqual((m.r[0], m.flags["c"]), (5, 1))

    def test_accumulator_immediates(self):
        for mod in ACC_MODULES:
            m = step(mod, b"\x14\xff", {0: 0}, carry=1)  # adc al, 0xff
            self.assertEqual((m.r[0], m.flags["c"]), (0, 1))
            m = step(mod, b"\x1c\x01", {0: 0}, carry=1)  # sbb al, 1
            self.assertEqual((m.r[0], m.flags["c"]), (0xFE, 1))
            m = step(mod, b"\x15\x01\x00\x00\x00", {0: (1 << 64) - 1})
            self.assertEqual(m.r[0], 0)
            m = step(mod, b"\x1d\x01\x00\x00\x00", {0: 1}, carry=1)
            self.assertEqual((m.r[0], m.flags["c"]), (0xFFFFFFFF, 1))
            m = step(mod, b"\x48\x15\xff\xff\xff\xff", {0: 2})
            self.assertEqual((m.r[0], m.flags["c"]), (1, 1))

    def test_widths_and_rex(self):
        for mod in MODULES:
            m = step(mod, b"\x66\x13\xc3", {0: 0x1122334455660001, 3: 2}, carry=1)
            self.assertEqual(m.r[0], 0x1122334455660004)
            m = step(mod, b"\x13\xc3", {0: (1 << 64) - 1, 3: 0})
            self.assertEqual(m.r[0], 0xFFFFFFFF)
            m = step(mod, b"\x4c\x13\xc3", {8: 40, 3: 1}, carry=1)  # adc r8, rbx
            self.assertEqual(m.r[8], 42)

    def test_legacy_high_byte_refused(self):
        for mod in MODULES:
            with self.assertRaises(mod.Fault):
                mod.decode(FakeImg(b"\x12\xe0"), BASE)  # adc ah, al


if __name__ == "__main__":
    unittest.main()
