"""The reconstructed exponent path including the caller's fractional scale."""
import unittest

from tools import re19_json_number_tail_115 as number


class Exponent(unittest.TestCase):
    env = {"table": [float(f"1e{i}") for i in range(309)], "scale": 1e308}

    def run_tail(self, text, pos, magnitude, positive=True):
        return number.tail_model(text, pos, magnitude, int(positive), self.env, resolve_exponent=True)

    def test_value_and_remainder_at_both_call_sites(self):
        for text, index, acc, positive, value, remainder in [
            (b"2E+3,", 1, 2, True, 2000., b","),
            (b"1.25e-2]", 1, 1, True, 0.0125, b"]"),
            (b"-0E9 ", 2, 0, False, -0., b" "),
            (b"1e-320", 1, 1, True, 1e-320, b""),
            (b"1e-2147483647.", 1, 1, True, 0., b"."),
            (b"-1e-21474836489999,", 2, 1, False, -0., b","),
            (b"0E99999999999999:", 1, 0, True, 0., b":"),
        ]:
            with self.subTest(text=text):
                tag, bits, cursor, _ = self.run_tail(text, index, acc, positive)
                self.assertEqual((tag, bits, text[cursor:]), (0, number.fbits(value), remainder))

    def test_error_code_and_byte_cursor(self):
        for text, code, cursor in [
            (b"2e", 5, 2), (b"2e-", 5, 3), (b"2e+,", 13, 4),
            (b"2e99999999999999,", 14, 12), (b"2e309 ", 14, 5),
            (b"2e308,", 14, 5),
        ]:
            with self.subTest(text=text):
                tag, _, end, trace = self.run_tail(text, 1, 2)
                self.assertEqual((tag, end, trace[-1]), (3, cursor, ("peek", code, cursor)))

    def test_signed_scale_boundaries(self):
        for acc, scale, text, positive, expected_tag, value in [
            (1, -2147483647, b"e-2", True, 0, 0.0),
            (0, 2147483647, b"e+1", False, 0, -0.0),
            (1, 2147483647, b"e+1", True, 3, None),
        ]:
            state = {"idx": 0}
            tag, bits, end, _ = number.exponent_handoff(
                text, acc, scale, positive, self.env, number.DEFAULT, [], state, True
            )
            self.assertEqual((tag, end), (expected_tag, len(text)))
            if value is not None:
                self.assertEqual(bits, number.fbits(value))

    def test_written_magnitude_limit_precedes_signed_scale(self):
        for text, scale, positive, want in [
            (b"e+2147483647,", -2147483647, True, (0, number.fbits(1.0), 12)),
            (b"e-2147483647,", 2147483647, False, (0, number.fbits(-1.0), 12)),
            (b"e+214748364899,", -2147483647, True, (3, number.error_word(2, 14, 12), 12)),
            (b"e-214748364899,", 2147483647, False, (0, number.fbits(-0.0), 14)),
        ]:
            with self.subTest(text=text, scale=scale):
                tag, bits, cursor, _ = number.exponent_handoff(
                    text, 1, scale, positive, self.env, number.DEFAULT, [], {"idx": 0}, True
                )
                self.assertEqual((tag, bits, cursor), want)
