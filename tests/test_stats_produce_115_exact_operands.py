import sys
import types
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import stats_produce_115 as m


class _S(str):
    pass


class _F(float):
    pass


class ExactOperands(unittest.TestCase):
    def test_malformed_refused(self):
        for value in (True, _F(1.5), "1.5", None):
            with self.assertRaises(ValueError, msg=repr(value)):
                m._format_f(value)
        for value in (_S("ab"), b"ab", 1, None):
            with self.assertRaises(ValueError, msg=repr(value)):
                m._byte_len(value)
            with self.assertRaises(ValueError, msg=repr(value)):
                m._append("a", value)
        with self.assertRaises(ValueError):
            m.ticker_sum({0: {1: 5}}, 0, 1)
        with self.assertRaises(ValueError):
            m.ticker_sum([[1, 5]], 0, 1)
        with self.assertRaises(ValueError):
            m.statistics_to_string({}, [], 0)
        with self.assertRaises(ValueError):
            m.statistics_to_string([], [("h", 0, [], None)], 0)
        src = {0x2A0: 1, 0x2A8: 2, 0x2B0: 1, 0x2B8: 3, 0x2C0: None}
        with self.assertRaises(ValueError):
            m.stats_copy_site([], src)
        with self.assertRaises(ValueError):
            m.stats_copy_site({}, list(src))

    def test_well_formed_preserved(self):
        self.assertEqual(m._format_f(1.5), "1.500000")
        self.assertEqual(m._byte_len("ab"), 2)
        self.assertEqual(m._append("a", "b"), "ab")
        self.assertEqual(m.ticker_sum([{1: 5}], 0, 1), 5)
        out, trace = m.statistics_to_string([], [], 0)
        self.assertEqual((out, trace), ("", ["lock:+0x38", "unlock:+0x38"]))
        dst = {}
        src = {0x2A0: 1, 0x2A8: 2, 0x2B0: 1, 0x2B8: 3, 0x2C0: None}
        self.assertIsNone(m.stats_copy_site(dst, src))
        self.assertEqual(dst[0x530], 1)


if __name__ == "__main__":
    unittest.main()
