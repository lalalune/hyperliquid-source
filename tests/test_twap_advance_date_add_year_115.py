import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import twap_advance_115 as tool  # noqa: E402


class DateAddYearBoundary(unittest.TestCase):
    def test_new_year_rolls_into_next_year(self):
        # 2025-12-31 + 1 day is 2026-01-01, not ordinal 366 of 2025.
        self.assertEqual(tool.mc_date_add(tool.pack_date(2025, 365), 1), tool.pack_date(2026, 1))

    def test_leap_year_end_rolls_into_next_year(self):
        # 2024 is a leap year: ordinal 366 is 2024-12-31, +1 day is 2025-01-01.
        self.assertEqual(tool.mc_date_add(tool.pack_date(2024, 366), 1), tool.pack_date(2025, 1))

    def test_back_over_new_year(self):
        self.assertEqual(tool.mc_date_add(tool.pack_date(2026, 1), -1), tool.pack_date(2025, 365))
        self.assertEqual(tool.mc_date_add(tool.pack_date(2025, 1), -1), tool.pack_date(2024, 366))

    def test_within_year_unchanged(self):
        self.assertEqual(tool.mc_date_add(tool.pack_date(2025, 100), 30), tool.pack_date(2025, 130))
        self.assertEqual(tool.mc_date_add(tool.pack_date(2025, 365), 365), tool.pack_date(2026, 365))


class DateAddYearBoundary_pr18207(unittest.TestCase):
    def test_new_year_rolls_the_year(self):
        # A TWAP due 2025-12-31 23:59:30 advances 30s past midnight:
        # the date add must land on 2026-01-01, not ordinal 366 of 2025.
        self.assertEqual(tool.mc_date_add(tool.pack_date(2025, 365), 1),
                         tool.pack_date(2026, 1))

    def test_leap_year_end_rolls_the_year(self):
        # 2024 is a leap year: ordinal 366 is 2024-12-31.
        self.assertEqual(tool.mc_date_add(tool.pack_date(2024, 366), 1),
                         tool.pack_date(2025, 1))

    def test_backwards_across_new_year(self):
        self.assertEqual(tool.mc_date_add(tool.pack_date(2026, 1), -1),
                         tool.pack_date(2025, 365))
        self.assertEqual(tool.mc_date_add(tool.pack_date(2025, 1), -1),
                         tool.pack_date(2024, 366))

    def test_catch_up_spanning_a_year(self):
        self.assertEqual(tool.mc_date_add(tool.pack_date(2025, 100), 365),
                         tool.pack_date(2026, 100))

    def test_within_year_unchanged(self):
        date = tool.pack_date(2025, 100)
        self.assertEqual(tool.mc_date_add(date, 1), date + 16)
        self.assertEqual(tool.mc_date_add(date, -1), date - 16)
        self.assertEqual(tool.mc_date_add(date, 0), date)


if __name__ == "__main__":
    unittest.main()
