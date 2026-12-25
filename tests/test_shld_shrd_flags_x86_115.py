import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as target  # noqa: E402


class X86115ShldShrdTests(unittest.TestCase):
    def run_op(self, op, high, low, width, count, via_cl=False, init_flags=(False, False, False, False, False)):
        m = target.Machine.__new__(target.Machine)
        m.regs = [0] * 16
        m.regs[0] = high
        m.regs[2] = low
        m.unsupported_flags = set()
        m.cf, m.of, m.zf, m.sf, m.pf = init_flags
        if via_cl:
            m.regs[target.RCX] = count
            row = target.Insn(0, 4, op, a=("r", 0), b=("r", 2), width=width, target=None)
        else:
            row = target.Insn(0, 4, op, a=("r", 0), b=("r", 2), width=width, target=count)
        m.step(row)
        return m

    def test_shld_shrd_flags_across_widths(self):
        for width in (2, 4, 8):
            bits = 8 * width
            mask = (1 << bits) - 1
            sign = 1 << (bits - 1)
            for op in ("shld", "shrd"):
                for via_cl in (False, True):
                    for high, low in ((sign, 1), (sign >> 1, 0), (mask, 0), (0xA5A5_A5A5_A5A5_A5A5 & mask, 0x5A5A_5A5A_5A5A_5A5A & mask)):
                        for count in (1, 2, bits - 1):
                            with self.subTest(op=op, width=width, via_cl=via_cl, count=count):
                                m = self.run_op(op, high, low, width, count, via_cl=via_cl)
                                if op == "shld":
                                    exp = ((high << count) | (low >> (bits - count))) & mask
                                    exp_cf = bool((high >> (bits - count)) & 1)
                                else:
                                    exp = ((high >> count) | (low << (bits - count))) & mask
                                    exp_cf = bool((high >> (count - 1)) & 1)
                                self.assertEqual(m.regs[0] & mask, exp)
                                self.assertIs(m.cf, exp_cf)
                                self.assertIs(m.zf, exp == 0)
                                self.assertIs(m.sf, bool(exp & sign))
                                self.assertIs(m.pf, bin(exp & 0xFF).count("1") % 2 == 0)
                                self.assertNotIn("cf", m.unsupported_flags)
                                self.assertNotIn("pf", m.unsupported_flags)
                                if count == 1:
                                    self.assertNotIn("of", m.unsupported_flags)
                                    self.assertIs(m.of, bool(high & sign) != bool(exp & sign))
                                else:
                                    self.assertIn("of", m.unsupported_flags)

    def test_zero_count_preserves_flags_and_zero_extends_32bit(self):
        m = self.run_op("shld", 0xDEAD_BEEF_1234_5678, 0, 4, 32, init_flags=(True, True, False, True, True))
        self.assertEqual(m.regs[0], 0x1234_5678)
        self.assertEqual((m.cf, m.of, m.zf, m.sf, m.pf), (True, True, False, True, True))
        self.assertEqual(m.unsupported_flags, set())


if __name__ == "__main__":
    unittest.main()
