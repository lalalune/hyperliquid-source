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


if __name__ == "__main__":
    unittest.main()
