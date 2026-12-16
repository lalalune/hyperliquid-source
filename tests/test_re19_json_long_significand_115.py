import os
import struct
import unittest

from tools.re19_json_long_significand_115 import (
    ExponentHandoff,
    FloatResult,
    ParseError,
    finish_long_fraction,
    finish_long_whole,
)

ENV = {"table": [float(f"1e{i}") for i in range(309)], "scale": 1e308}


def bits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


class LongSignificand(unittest.TestCase):
    def test_whole_digit_count_sets_scale(self):
        text = b"184467440737095516169,tail"
        coefficient = 1844674407370955161
        before_overflow = 19
        self.assertEqual(
            finish_long_whole(text, before_overflow, coefficient, True, ENV),
            FloatResult(bits(float(coefficient) * 100), 21),
        )
        self.assertEqual(
            finish_long_whole(text, before_overflow, coefficient, False, ENV),
            FloatResult(bits(-float(coefficient) * 100), 21),
        )

    def test_fraction_consumes_digits_without_scaling(self):
        coefficient = 9123456789012345678
        for suffix in (b"9012,", b"0000,", b"7777,"):
            with self.subTest(suffix=suffix):
                self.assertEqual(
                    finish_long_fraction(suffix, 0, coefficient, -18, True, ENV),
                    FloatResult(bits(float(coefficient) / 1e18), 4),
                )
        self.assertEqual(
            finish_long_fraction(b"7]", 0, coefficient, -500, False, ENV),
            FloatResult(bits(-0.0), 1),
        )

    def test_whole_overflow_can_admit_one_fractional_digit(self):
        coefficient = 1844674407370955161
        self.assertEqual(
            finish_long_whole(b"6.57e0", 0, coefficient, True, ENV),
            ExponentHandoff(18446744073709551615, 0, True, 4),
        )
        self.assertEqual(
            finish_long_whole(b"6.67e0", 0, coefficient, True, ENV),
            ExponentHandoff(coefficient, 1, True, 4),
        )
        self.assertEqual(
            finish_long_fraction(b"678E0", 0, coefficient, -7, False, ENV),
            ExponentHandoff(coefficient, -7, False, 3),
        )

    def test_error_cursor(self):
        coefficient = 1844674407370955161
        self.assertEqual(finish_long_whole(b"6.", 0, coefficient, True, ENV), ParseError(5, 2))
        self.assertEqual(finish_long_whole(b"6.,", 0, coefficient, True, ENV), ParseError(13, 2))
        self.assertEqual(
            finish_long_whole(b"9" * 310 + b"]", 0, coefficient, True, ENV), ParseError(14, 310)
        )



class Re19JsonLongSignificand115ExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'tools', 're19_json_long_significand_115.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        env = {"table": [float(f"1e{i}") for i in range(309)], "scale": 1e308}
        with self.assertRaises(ValueError):
            tool.digit_end(b"123x", True)
        with self.assertRaises(ValueError):
            tool.digit_end("123x", 0)
        with self.assertRaises(ValueError):
            tool.finish_long_fraction(b"7]", 0, 9123456789012345678, -18, 1, env)
        with self.assertRaises(ValueError):
            tool.finish_long_fraction(b"7]", 0, 9123456789012345678, -18, True, [])
        result = tool.finish_long_fraction(b"7]", 0, 9123456789012345678, -18, True, env)
        self.assertEqual(result.cursor, 1)
        tool._exact_tables()


if __name__ == "__main__":
    unittest.main()
