"""Fail-closed FDE uniqueness for fee_schedule_post_static."""
import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import fee_schedule_post_static as subject

SPAN = (0x1000, 0x1100)
ROW = {'start': 0x1000, 'end': 0x1100, 'fde': 0x2000, 'cie': 0x2100}

class UniqueFdeTests(unittest.TestCase):
    def test_valid_single_match(self):
        fs = [{'start': 0x900, 'end': 0x1000}, dict(ROW)]
        self.assertIs(subject._unique_fde(fs, SPAN, 'chain iterator'), fs[1])
    def test_missing_refused(self):
        with self.assertRaises(Exception):
            subject._unique_fde([], SPAN, 'chain iterator')
    def test_duplicate_refused(self):
        with self.assertRaises(Exception):
            subject._unique_fde([dict(ROW), dict(ROW)], SPAN, 'chain iterator')
    def test_malformed_row_refused(self):
        for bad in [{'end': 0x1100}, {'start': True, 'end': 0x1100},
                    {'start': '4096', 'end': 0x1100}, dict(ROW, end=None)]:
            with self.assertRaises(Exception):
                subject._unique_fde([bad, dict(ROW)], SPAN, 'chain iterator')

if __name__ == '__main__':
    unittest.main()
