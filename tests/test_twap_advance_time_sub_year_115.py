import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import twap_advance_115 as tool  # noqa: E402


class TimeSubYearBoundary(unittest.TestCase):
    def test_new_year_is_forty_seconds_not_147_days(self):
        # now 2026-01-01 00:00:10, due moment 2025-12-31 23:59:30.
        now = (tool.pack_date(2026, 1), 10, 0)
        moment = (tool.pack_date(2025, 365), 86370, 0)
        self.assertEqual(tool.mc_time_sub(now, moment), (40, 0))

    def test_leap_year_boundary_is_one_day(self):
        # 2024 is a leap year: ordinal 366 is 2024-12-31.
        now = (tool.pack_date(2025, 1), 0, 0)
        moment = (tool.pack_date(2024, 366), 0, 0)
        self.assertEqual(tool.mc_time_sub(now, moment), (86400, 0))

    def test_same_date_unchanged(self):
        date = tool.pack_date(2025, 100)
        self.assertEqual(tool.mc_time_sub((date, 10, 5), (date, 9, 10)), (0, 999999995))
        self.assertEqual(tool.mc_time_sub((date, 9, 10), (date, 10, 5)), (-1, 5))


if __name__ == "__main__":
    unittest.main()
