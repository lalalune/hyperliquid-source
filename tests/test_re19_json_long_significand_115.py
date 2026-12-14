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

    def test_entry_state_read_exactly(self):
        coefficient = 1844674407370955161
        bad_calls = [
            # A str crashes in the digit compare and a list of byte
            # values is walked as the input; neither is exact bytes.
            lambda: finish_long_fraction("678E0", 0, coefficient, -7, True, ENV),
            lambda: finish_long_fraction([54, 55], 0, coefficient, -7, True, ENV),
            lambda: finish_long_fraction(bytearray(b"678E0"), 0, coefficient, -7, True, ENV),
            # A negative cursor reads from the end of the input, a
            # bool/float cursor aliases an index, and a cursor past
            # the end names no digit.
            lambda: finish_long_fraction(b"7]", -1, coefficient, -7, True, ENV),
            lambda: finish_long_fraction(b"678E0", True, coefficient, -7, True, ENV),
            lambda: finish_long_whole(b"6.57e0", 7, coefficient, True, ENV),
            # The retained coefficient is a u64: bool, negative and
            # past-u64 spellings must not ride into the handoff.
            lambda: finish_long_fraction(b"678E0", 0, True, -7, True, ENV),
            lambda: finish_long_fraction(b"678E0", 0, -1, -7, True, ENV),
            lambda: finish_long_fraction(b"678E0", 0, 1 << 64, -7, True, ENV),
            # The sign and scale are a bool and an exact integer.
            lambda: finish_long_fraction(b"678E0", 0, coefficient, -7, 1, ENV),
            lambda: finish_long_fraction(b"678E0", 0, coefficient, True, True, ENV),
            lambda: finish_long_whole(b"6.57e0", 0, coefficient, "yes", ENV),
        ]
        for call in bad_calls:
            with self.assertRaises(ValueError):
                call()
        # The documented shapes still hand off exactly as before.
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


if __name__ == "__main__":
    unittest.main()
