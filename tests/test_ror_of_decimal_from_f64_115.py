import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import decimal_from_f64_115 as target  # noqa: E402


class DecimalFromF64RorOfTests(unittest.TestCase):
    def make_machine(self):
        m = target.Machine.__new__(target.Machine)
        m.flags = [False, True, False, False, True]
        return m

    def test_1bit_ror_sets_of_as_xor_of_top_two_result_bits(self):
        cases = [
            (0x0000_0000_0000_0001, 0x8000_0000_0000_0000, True, True),
            (0x8000_0000_0000_0001, 0xC000_0000_0000_0000, True, False),
            (0x8000_0000_0000_0000, 0x4000_0000_0000_0000, False, True),
            (0x0000_0000_0000_0002, 0x0000_0000_0000_0001, False, False),
        ]
        for val, exp_res, exp_cf, exp_of in cases:
            m = self.make_machine()
            res = m.shift(1, val, 1, 64)
            self.assertEqual(res, exp_res)
            self.assertEqual(m.flags, [exp_cf, True, False, exp_of, True])
        m = self.make_machine()
        m.shift(1, 1, 2, 64)
        self.assertIsNone(m.flags[3])


if __name__ == "__main__":
    unittest.main()
