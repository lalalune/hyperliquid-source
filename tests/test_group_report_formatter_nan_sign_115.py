"""Signed-NaN rendering in the node #115 group-report formatter (RE-001).

0x5f6c320 hands two raw doubles to __snprintf_chk "%.2f": the level
multiplier (movsd 0xaf8(%rdi),%xmm0 at 0x5f6c347, with ucomisd/jp at
0x5f6c353 sending NaN to the special branch) and the max score
(movsd (%rax),%xmm0 at 0x5f6c412). glibc prints "-nan" for a NaN whose
sign bit is set, which is the default NaN x86 SSE arithmetic produces.
"""

from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from group_report_formatter_115 import format_group_report

NEG_NAN = struct.unpack("<d", struct.pack("<Q", 0xFFF8000000000000))[0]
POS_NAN = struct.unpack("<d", struct.pack("<Q", 0x7FF8000000000000))[0]


def _obj(**over):
    obj = {"flag_a90": 1, "count": 0, "af8": 0.0, "af0": 0, "arr18": [9],
           "max_score": 0.0, "bd0": 0, "bc8": 0, "b38": 0}
    obj.update(over)
    return obj


class GroupReportNanSignTest(unittest.TestCase):
    def test_max_score_negative_nan(self):
        self.assertEqual(format_group_report(_obj(max_score=NEG_NAN), []),
                         "files] max score -nan")

    def test_suffix_follows_the_longer_score(self):
        # The suffix offset is ebp + the snprintf return (0x5f6c458).
        self.assertEqual(
            format_group_report(_obj(max_score=NEG_NAN, b38=3), []),
            "files] max score -nan (3 files need compaction)")

    def test_level_multiplier_negative_nan(self):
        out = format_group_report(
            _obj(flag_a90=0, count=2, af8=NEG_NAN), [(0, 8), (0, 16)])
        self.assertEqual(
            out, "base level 0 level multiplier -nan max bytes base 9 "
                 "files[1 2] max score 0.00")

    def test_other_values_unchanged(self):
        for value, text in ((POS_NAN, "nan"), (float("inf"), "inf"),
                            (float("-inf"), "-inf"), (-0.0, "-0.00"),
                            (1.5, "1.50")):
            self.assertEqual(format_group_report(_obj(max_score=value), []),
                             "files] max score " + text)


if __name__ == "__main__":
    unittest.main()
