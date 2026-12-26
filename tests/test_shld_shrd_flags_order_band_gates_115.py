import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import order_band_gates_115 as target  # noqa: E402


class ShldShrdSemanticsTests(unittest.TestCase):
    def run_op(self, op, high, low, width, count, flags, via_cl=False):
        m = target.Machine.__new__(target.Machine)
        m.regs = [0] * 16
        m.intercepts = {}
        m.regs[0] = high
        m.regs[2] = low
        if via_cl:
            m.regs[target.RCX] = count
            row = target.Insn(0, 4, op, a=("r", 0), b=("r", 2), width=width, target=None)
        else:
            row = target.Insn(0, 4, op, a=("r", 0), b=("r", 2), width=width, target=count)
        m.cf, m.of, m.zf, m.sf, m.pf = flags
        m.step(row)
        return m

    def test_shld_shrd_width_count_and_flags(self):
        for width in (2, 4, 8):
            bits = 8 * width
            mask = (1 << bits) - 1
            sign = 1 << (bits - 1)
            counts = (1, 2, 8, 15, 16) if width == 2 else (1, 2, min(bits // 2, 31), min(bits - 1, 31))
            for op, via_cl in [("shld", False), ("shld", True), ("shrd", False), ("shrd", True)]:
                for high, low in (
                    (0, 0),
                    (1, 0),
                    (0, 1),
                    (sign, 0),
                    (0xA5A5A5A5A5A5A5A5 & mask, 0x5A5A5A5A5A5A5A5A & mask),
                    (0x0102030405060708 & mask, 0xF0E0D0C0B0A09080 & mask),
                ):
                    for count in counts:
                        with self.subTest(
                            op=op, width=width, via_cl=via_cl,
                            high=high, low=low, count=count,
                        ):
                            init_high = (0xDEADBEEF00000000 | high) if width == 4 else (
                                (0xCAFEBABE12340000 | high) if width == 2 else high
                            )
                            m = self.run_op(
                                op, init_high, low, width, count,
                                (None, None, None, None, None),
                                via_cl=via_cl,
                            )
                            if op == "shld":
                                pair = (high << bits) | low
                                expected = ((pair << count) >> bits) & mask
                                expected_cf = bool((pair >> (2 * bits - count)) & 1)
                            else:
                                pair = (low << bits) | high
                                expected = (pair >> count) & mask
                                expected_cf = bool((pair >> (count - 1)) & 1)
                            if width == 4:
                                self.assertEqual(m.regs[0], expected)
                            elif width == 2:
                                self.assertEqual(m.regs[0], (init_high & ~0xFFFF) | expected)
                            else:
                                self.assertEqual(m.regs[0], expected)
                            self.assertIs(m.cf, expected_cf)
                            self.assertIs(m.zf, expected == 0)
                            self.assertIs(m.sf, bool(expected & sign))
                            expected_pf = bin(expected & 0xFF).count("1") % 2 == 0
                            self.assertIs(m.pf, expected_pf)
                            self.assertIs(m.condition(10), expected_pf)
                            self.assertIs(m.condition(11), not expected_pf)
                            if count == 1:
                                expected_of = bool(high & sign) != bool(expected & sign)
                                self.assertIs(m.of, expected_of)

    def test_zero_and_masked_zero_count_preserves_flags_and_zero_extends_32(self):
        for width in (2, 4, 8):
            wrapped_zero = 32  # SHLD/SHRD count masks to 5 bits at every width
            for op, via_cl in [("shld", False), ("shld", True), ("shrd", False), ("shrd", True)]:
                for count in (0, wrapped_zero):
                    for init_flags in (
                        (False, False, False, False, False),
                        (True, True, True, True, True),
                    ):
                        with self.subTest(
                            op=op, width=width, via_cl=via_cl,
                            count=count, init_flags=init_flags,
                        ):
                            init_val = 0xDEADBEEF12345678
                            m = self.run_op(
                                op, init_val, 0xCAFEBABE99887766, width, count,
                                init_flags, via_cl=via_cl,
                            )
                            expected_reg = (init_val & 0xFFFFFFFF) if width == 4 else init_val
                            self.assertEqual(m.regs[0], expected_reg)
                            self.assertEqual((m.cf, m.of, m.zf, m.sf, m.pf), init_flags)


if __name__ == "__main__":
    unittest.main()
