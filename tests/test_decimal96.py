import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import decimal96 as tool  # noqa: E402

PARAMS = (0xCCCCCCCD, 0x199999999999999A, 0xCCCCCCCCCCCCCCCD)


class ExactWords(unittest.TestCase):
    def test_negative_limbs_are_refused(self):
        with self.assertRaises(ValueError):
            tool.string_spec(-1, 0, 0, 0)
        with self.assertRaises(ValueError):
            tool.string_spec(0, 0, -1, 1 << 16)
        with self.assertRaises(ValueError):
            tool.limb_relation(-1, 0, 0, 1 << 16, PARAMS)

    def test_bool_and_float_words_are_refused(self):
        with self.assertRaises(ValueError):
            tool.string_spec(True, 0, 0, 0)
        with self.assertRaises(ValueError):
            tool.string_spec(1.0, 0, 0, 0)
        with self.assertRaises(ValueError):
            tool.limb_relation(0, 0, 1.0, 1 << 16, PARAMS)
        with self.assertRaises(ValueError):
            tool.limb_relation(1, 0, 0, True, PARAMS)

    def test_over_u32_words_are_refused(self):
        with self.assertRaises(ValueError):
            tool.string_spec(1 << 32, 0, 0, 0)
        with self.assertRaises(ValueError):
            tool.limb_relation(0, 1 << 32, 0, 1 << 16, PARAMS)
        with self.assertRaises(ValueError):
            tool.string_spec(1, 0, 0, -1)

    def test_genuine_words_still_agree(self):
        values = [0, 1, 10, 100, 999, 10 ** 9, 2 ** 32 - 1, 2 ** 32,
                  2 ** 64 - 1, 2 ** 96 - 1, 12345678901234567890]
        flags = [0, 1 << 16, 8 << 16, 28 << 16,
                 0x80000000 | (3 << 16), (27 << 16) | 0x40000001]
        for value in values:
            lo, mid, hi = value & tool.U32, (value >> 32) & tool.U32, value >> 64
            for flag in flags:
                self.assertEqual(tool.limb_relation(lo, mid, hi, flag, PARAMS),
                                 tool.string_spec(lo, mid, hi, flag))


class NeedExactTests(unittest.TestCase):
    def test_need_requires_exact_bool_and_str(self):
        self.assertIsNone(tool.need(True, "ok"))
        for bad in (1, "false", [1]):
            with self.assertRaisesRegex(ValueError, "exact bool"):
                tool.need(bad, "x")
        with self.assertRaisesRegex(ValueError, "exact bool"):
            tool.need(True, 123)
        with self.assertRaisesRegex(ValueError, "checked fact"):
            tool.need(False, "checked fact")

if __name__ == "__main__":
    unittest.main()
