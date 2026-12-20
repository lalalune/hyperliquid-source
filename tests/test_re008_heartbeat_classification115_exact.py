import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import re008_heartbeat_classification115 as subject


class _IntSubclass(int):
    pass


class _FloatSubclass(float):
    pass


class HeartbeatClassificationExactTypeTests(unittest.TestCase):
    def test_exact_round_trip_and_classify(self):
        self.assertEqual(subject.bits(subject.value(0x3FF0000000000000)),
                         0x3FF0000000000000)
        self.assertEqual(
            subject.classify(True, 2.0, 1.0, 1.0, False, 0.0),
            ("ratio", str(subject.bits(2.0))))
        self.assertEqual(
            subject.classify(False, 0.0, 0.0, 0.0, False, 0.0),
            ("missing", "0"))

    def test_value_rejects_non_exact_or_out_of_range_qword(self):
        for raw in (True, _IntSubclass(1), 1.0, -1, 1 << 64):
            with self.assertRaises(ValueError):
                subject.value(raw)

    def test_bits_rejects_non_exact_double(self):
        for number in (1, True, _FloatSubclass(1.0)):
            with self.assertRaises(ValueError):
                subject.bits(number)

    def test_classify_rejects_non_exact_fields(self):
        good = [True, 2.0, 1.0, 1.0, False, 0.0]
        bad = [1, 2, _IntSubclass(1), 1, "false", 0]
        for index, replacement in enumerate(bad):
            args = list(good)
            args[index] = replacement
            with self.assertRaises(ValueError):
                subject.classify(*args)
        with self.assertRaises(ValueError):
            subject.classify(True, _FloatSubclass(2.0), 1.0, 1.0,
                             False, 0.0)


if __name__ == "__main__":
    unittest.main()
