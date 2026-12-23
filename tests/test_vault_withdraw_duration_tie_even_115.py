import math
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import vault_withdraw_gate_115 as T  # noqa: E402


class DurationTieEvenTests(unittest.TestCase):
    def test_ties_round_to_even(self):
        # core::time try_from_secs_f64 doc examples: these f64
        # values are exactly 976562.5 ns / 2929687.5 ns.
        self.assertEqual(T.model_duration(0x3F50000000000000), (0, 976562))
        self.assertEqual(T.model_duration(0x3F68000000000000), (0, 2929688))
        self.assertEqual(T.model_duration(0x3FF0040000000000), (1, 976562))
        self.assertEqual(T.model_duration(0x3FF00C0000000000), (1, 2929688))
        # A one-hour-plus lock with the same tie fraction.
        self.assertEqual(T.model_duration(T.bits64(3600 + 1 / 1024)),
                         (3600, 976562))

    def test_ordinary_and_carry(self):
        self.assertEqual(T.model_duration(T.bits64(0.0)), (0, 0))
        self.assertEqual(T.model_duration(T.bits64(3600.25)),
                         (3600, 250000000))
        self.assertEqual(T.model_duration(T.bits64(0.999999999501)), (1, 0))

    def test_exact_half_and_each_neighbor(self):
        # k/1024 seconds is k*1953125/2 ns. Odd k makes an exact tie.
        for whole in (0, 1, 3600, 1 << 20):
            for k in range(1, 1024, 2):
                tie = whole + k / 1024
                low = k * 1_953_125 // 2
                for value, expected in (
                    (math.nextafter(tie, 0), low),
                    (tie, low + (low & 1)),
                    (math.nextafter(tie, math.inf), low + 1),
                ):
                    self.assertEqual(T.model_duration(T.bits64(value)),
                                     (whole, expected), (whole, k, value))


if __name__ == "__main__":
    unittest.main()
