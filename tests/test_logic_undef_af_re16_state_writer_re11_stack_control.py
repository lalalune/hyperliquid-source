"""AF must be poisoned after AND/OR/XOR/TEST (Intel SDM: AF undefined),
and defined by add/adc/sub/sbb bit-3 carry/borrow, in both evaluators."""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "tools"))

import re11_stack_control115 as sc  # noqa: E402
import re16_state_writer115 as sw  # noqa: E402


def machines():
    return [("re16-state-writer", sw.EqTrace(None)),
            ("re11-stack-control", sc.Machine(None))]


class LogicUndefAf(unittest.TestCase):
    def test_reset_defines_af(self):
        for name, m in machines():
            with self.subTest(name):
                m.reset()
                self.assertIs(m.af, False)

    def test_logic_poisons_af(self):
        for name, m in machines():
            with self.subTest(name):
                m.reset()
                m.flags_add(0xF, 1, 32)
                self.assertIs(m.af, True)
                m.flags_logic(0x1234, 32)
                self.assertIsNone(m.af)
                self.assertFalse(m.cf)
                self.assertFalse(m.of)

    def test_add_sub_define_af(self):
        for name, m in machines():
            with self.subTest(name):
                m.reset()
                m.flags_add(0xF, 1, 32)
                self.assertIs(m.af, True)
                m.flags_add(0x1, 1, 32)
                self.assertIs(m.af, False)
                m.flags_sub(0x10, 1, 32)
                self.assertIs(m.af, True)
                m.flags_sub(0x11, 1, 32)
                self.assertIs(m.af, False)

    def test_adc_sbb_carry_in(self):
        for name, m in machines():
            with self.subTest(name):
                m.reset()
                m.cf = True
                m.flags_adc(0xE, 0, 32)
                self.assertIs(m.af, False)
                m.cf = True
                m.flags_adc(0xF, 0, 32)
                self.assertIs(m.af, True)
                m.cf = True
                m.flags_sbb(0x10, 0, 32)
                self.assertIs(m.af, True)
                m.cf = False
                m.flags_sbb(0x10, 0, 32)
                self.assertIs(m.af, False)

    def test_adc_sbb_undefined_cf_poisons_and_fails(self):
        for name, m in machines():
            with self.subTest(name):
                m.reset()
                m.cf = None
                with self.assertRaises(Exception):
                    m.flags_adc(1, 1, 32)
                self.assertIsNone(m.af)
                m.cf = None
                with self.assertRaises(Exception):
                    m.flags_sbb(1, 1, 32)
                self.assertIsNone(m.af)


if __name__ == "__main__":
    unittest.main()
