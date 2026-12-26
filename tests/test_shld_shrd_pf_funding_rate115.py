import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import funding_rate115 as target  # noqa: E402


class ShldShrdPfTests(unittest.TestCase):
    def run_op(self, op, high, low, width, count, flags, via_cl=False):
        m = target.Machine.__new__(target.Machine)
        m.regs = [0] * 16
        m.regs[0] = high
        m.regs[1] = low
        if via_cl:
            m.regs[target.RCX] = count
            row = target.Insn(0, 4, op, a=("r", 0), b=("r", 1), width=width, target=None)
        else:
            row = target.Insn(0, 4, op, a=("r", 0), b=("r", 1), width=width, target=count)
        m.cf, m.of, m.zf, m.sf, m.pf = flags
        m.step(row)
        return m

    def test_shld_shrd_sets_pf_and_jp_jnp(self):
        for width in (2, 4, 8):
            bits = 8 * width
            mask = (1 << bits) - 1
            counts = (1, 2, 8, 15, 16) if width == 2 else (1, 2, min(bits // 2, 31), min(bits - 1, 31))
            for op, via_cl in [("shld", False), ("shld", True), ("shrd", False), ("shrd", True), ("shrdi", False)]:
                for high, low in (
                    (0, 0),
                    (1, 0),
                    (0, 1),
                    (0xA5A5A5A5A5A5A5A5 & mask, 0x5A5A5A5A5A5A5A5A & mask),
                    (mask, 0),
                    (0x0102030405060708 & mask, 0xF0E0D0C0B0A09080 & mask),
                ):
                    for count in counts:
                        with self.subTest(
                            op=op, width=width, via_cl=via_cl,
                            high=high, low=low, count=count,
                        ):
                            m = self.run_op(
                                op, high, low, width, count,
                                (None, None, None, None, None),
                                via_cl=via_cl,
                            )
                            res = m.regs[0] & mask
                            expected_pf = bin(res & 0xFF).count("1") % 2 == 0
                            self.assertIs(m.pf, expected_pf)
                            self.assertIs(m.condition(10), expected_pf)
                            self.assertIs(m.condition(11), not expected_pf)

    def test_zero_and_masked_zero_count_preserves_pf(self):
        for width in (2, 4, 8):
            wrapped_zero = 32  # SHLD/SHRD count masks to 5 bits at every width
            for op, via_cl in [("shld", False), ("shld", True), ("shrd", False), ("shrd", True), ("shrdi", False)]:
                for count in (0, wrapped_zero):
                    for pf_init in (False, True):
                        with self.subTest(
                            op=op, width=width, via_cl=via_cl,
                            count=count, pf_init=pf_init,
                        ):
                            m = self.run_op(
                                op, 0x1234, 0x5678, width, count,
                                (False, False, False, False, pf_init),
                                via_cl=via_cl,
                            )
                            self.assertIs(m.pf, pf_init)
                            self.assertIs(m.condition(10), pf_init)
                            self.assertIs(m.condition(11), not pf_init)


if __name__ == "__main__":
    unittest.main()
