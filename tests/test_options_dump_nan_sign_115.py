"""Signed-NaN rendering in the node #115 options dump (RE-001).

The ColumnFamilyOptions dump at 0x60b50c0 prints its double fields
(max_bytes_for_level_multiplier at +0xa8,
memtable_prefix_bloom_size_ratio at +0x38, the blob GC ratios and
experimental_mempurge_threshold) with the C "%f" conversion. glibc
prints "-nan" for a NaN whose sign bit is set, which is the
default QNaN x86 SSE arithmetic produces (e.g. 0.0 / 0.0); Python's
"%f" drops the sign for both spellings.
"""

from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from options_dump_115 import dump_lines

NEG_NAN = struct.unpack("<d", struct.pack("<Q", 0xFFF8000000000000))[0]
POS_NAN = struct.unpack("<d", struct.pack("<Q", 0x7FF8000000000000))[0]


def _line(opts, prefix):
    return [line for line in dump_lines(opts)
            if line.startswith(prefix)][0]


class OptionsDumpNanSignTest(unittest.TestCase):
    def test_negative_nan_multiplier(self):
        self.assertEqual(
            _line({"max_bytes_for_level_multiplier": NEG_NAN},
                  "Options.max_bytes_for_level_multiplier:"),
            "Options.max_bytes_for_level_multiplier: -nan")

    def test_negative_nan_ratio(self):
        self.assertEqual(
            _line({"memtable_prefix_bloom_size_ratio": NEG_NAN},
                  "Options.memtable_prefix_bloom_size_ratio:"),
            "Options.memtable_prefix_bloom_size_ratio: -nan")

    def test_other_values_unchanged(self):
        for value, text in ((POS_NAN, "nan"), (float("inf"), "inf"),
                            (float("-inf"), "-inf"), (-0.0, "-0.000000"),
                            (0.0, "0.000000"), (1.5, "1.500000")):
            self.assertEqual(
                _line({"max_bytes_for_level_multiplier": value},
                      "Options.max_bytes_for_level_multiplier:"),
                "Options.max_bytes_for_level_multiplier: " + text)


if __name__ == "__main__":
    unittest.main()
