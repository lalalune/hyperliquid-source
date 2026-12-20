import struct
import unittest

from tools.re19_json_long_significand_115 import (
    ExponentHandoff,
    FloatResult,
    ParseError,
    after_dot,
    digit_end,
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

    def test_inexact_inputs_refuse(self):
        # A str buffer crashed raw in the digit comparisons and a
        # list of ints was walked as the buffer (its slices never
        # equal b"e"/b"E"); a bool cursor leaked into the result, a
        # float cursor crashed raw, a negative cursor read the
        # tail, and a past-end cursor was accepted; float, bool,
        # negative, and wider-than-u64 coefficients rode into the
        # exponent handoff; a float scale crashed raw in the tail
        # and a bool scale aliased 1; int and float signs were
        # stored where a bool belongs; a non-dict env crashed raw
        # and int table entries aliased the f64 powers of ten.
        # Inexact spellings refuse with ValueError instead, while
        # the env stays unread on the exponent arm.
        coefficient = 1844674407370955161
        self.assertEqual(
            finish_long_fraction(b"678E0", 0, coefficient, -7, True, []),
            ExponentHandoff(coefficient, -7, True, 3),
        )
        self.assertEqual(digit_end(b"123x", 0), 3)
        for bad in (
            lambda: finish_long_fraction("678E0", 0, coefficient, -7, True, ENV),
            lambda: finish_long_fraction([54, 55, 56], 0, coefficient, -7, True, ENV),
            lambda: finish_long_fraction(bytearray(b"678E0"), 0, coefficient, -7, True, ENV),
            lambda: finish_long_fraction(b",", True, coefficient, -7, True, ENV),
            lambda: finish_long_fraction(b"678", 0.0, coefficient, -7, True, ENV),
            lambda: digit_end(b",7", -1),
            lambda: finish_long_fraction(b"7", 5, coefficient, -7, True, ENV),
            lambda: finish_long_fraction(b"678E0", 0, 1.0, -7, True, ENV),
            lambda: finish_long_fraction(b"678E0", 0, True, -7, True, ENV),
            lambda: finish_long_fraction(b"678E0", 0, -1, -7, True, ENV),
            lambda: finish_long_fraction(b"678E0", 0, 1 << 64, -7, True, ENV),
            lambda: finish_long_fraction(b"7,", 0, coefficient, -7.0, True, ENV),
            lambda: finish_long_fraction(b"7,", 0, coefficient, True, True, ENV),
            lambda: finish_long_fraction(b"678E0", 0, coefficient, -7, 1, ENV),
            lambda: finish_long_fraction(b"7,", 0, coefficient, -7, 1.0, ENV),
            lambda: finish_long_fraction(b"7,", 0, coefficient, -7, True, []),
            lambda: finish_long_fraction(b"7,", 0, coefficient, -7, True, {"table": "x", "scale": 1e308}),
            lambda: finish_long_fraction(b"7,", 0, coefficient, -7, True, {"table": [1] * 309, "scale": 1e308}),
            lambda: finish_long_fraction(b"7,", 0, coefficient, -500, True, {"table": [1.0] * 309, "scale": "x"}),
            lambda: after_dot(b"6.", 2, coefficient, 0, True, ENV),
        ):
            with self.assertRaises(ValueError):
                bad()

    def test_respelled_env_keys_refuse_and_exponent_arm_unread(self):
        class Resp(str):
            pass
        coefficient = 1844674407370955161
        for name in ("table", "scale"):
            env = dict(ENV)
            env[Resp(name)] = env.pop(name)
            with self.assertRaises(KeyError):
                finish_long_fraction(b"7,", 0, coefficient, -7,
                                     True, env)
            # The exponent arm never reads the env.
            self.assertEqual(
                finish_long_fraction(b"678E0", 0, coefficient, -7,
                                     True, env),
                ExponentHandoff(coefficient, -7, True, 3),
            )

    def test_error_cursor(self):
        coefficient = 1844674407370955161
        self.assertEqual(finish_long_whole(b"6.", 0, coefficient, True, ENV), ParseError(5, 2))
        self.assertEqual(finish_long_whole(b"6.,", 0, coefficient, True, ENV), ParseError(13, 2))
        self.assertEqual(
            finish_long_whole(b"9" * 310 + b"]", 0, coefficient, True, ENV), ParseError(14, 310)
        )


if __name__ == "__main__":
    unittest.main()
