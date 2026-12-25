"""Unspellable %f/%s fields in the node #115 options dump and stats
produce models (RE-001).

Both models print double fields with the C "%f" conversion and name
fields with "%s" over a std::string char pointer. A double field
spelled by an exact int past the double range has no double spelling:
float() raised a bare OverflowError instead of the models' ValueError
refusal. A name field spelled by a non-string fell through to
Python's %s, fabricating a factory/ticker name from its repr
(123 -> "123", True -> "True", b"x" -> "b'x'"), and a lone surrogate
has no UTF-8 byte spelling at all.
"""

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from options_dump_115 import dump_lines
from stats_produce_115 import histogram_data, histogram_line, stats_emit, ticker_line


class KeyStr(str):
    pass


def _hist(p50=1.0):
    return {"p50": p50, "p95": 2.0, "p99": 3.0, "p100": 4.0,
            "count": 5, "sum": 6}


class UnspellableFieldsTest(unittest.TestCase):
    def test_options_dump_huge_int_double_refused(self):
        with self.assertRaises(ValueError):
            dump_lines({"max_bytes_for_level_multiplier": 10 ** 400})
        with self.assertRaises(ValueError):
            dump_lines({"memtable_prefix_bloom_size_ratio": -(10 ** 400)})

    def test_options_dump_non_text_name_refused(self):
        for bad in (123, True, b"cmp", "\ud800", KeyStr("cmp")):
            with self.assertRaises(ValueError):
                dump_lines({"comparator": bad})
            with self.assertRaises(ValueError):
                dump_lines({"table_properties_collectors": [bad]})

    def test_options_dump_controls(self):
        self.assertIn("Options.merge_operator: None", dump_lines({}))
        self.assertIn("Options.comparator: cmp",
                      dump_lines({"comparator": "cmp\x00tail"}))
        self.assertIn(
            "Options.max_bytes_for_level_multiplier: 1.500000",
            dump_lines({"max_bytes_for_level_multiplier": 1.5}))
        self.assertIn(
            "Options.table_properties_collectors: a;b;",
            dump_lines({"table_properties_collectors": ["a", "b"]}))

    def test_stats_huge_int_double_refused(self):
        with self.assertRaises(ValueError):
            histogram_data(10 ** 400, 0, 0, 0, 0, 0, 0, 0, 0)
        with self.assertRaises(ValueError):
            histogram_line("h", _hist(p50=10 ** 400))

    def test_stats_non_text_name_refused(self):
        for bad in (123, True, None, b"x", "\ud800", KeyStr("x")):
            with self.assertRaises(ValueError):
                ticker_line(bad, 1)
            with self.assertRaises(ValueError):
                histogram_line(bad, _hist())
        with self.assertRaises(ValueError):
            stats_emit(123)

    def test_stats_controls(self):
        self.assertEqual(ticker_line("x\x00y", 7), "x COUNT : 7\n")
        self.assertEqual(
            histogram_line("h", _hist()),
            "h P50 : 1.000000 P95 : 2.000000 P99 : 3.000000 "
            "P100 : 4.000000 COUNT : 5 SUM : 6\n")
        self.assertIsNone(stats_emit(None))
        self.assertIn("ok", stats_emit("ok"))


if __name__ == "__main__":
    unittest.main()
