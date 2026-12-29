import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import neighbor_statics


class BodyMapDuplicateStartTest(unittest.TestCase):
    def test_duplicate_fde_start_refused(self):
        rows = [{'start': 0x1000, 'end': 0x1010},
                {'start': 0x1000, 'end': 0x1020}]
        with mock.patch.object(neighbor_statics, 'fde_extents',
                               return_value=(None, rows, None)):
            with self.assertRaises(ValueError):
                neighbor_statics.body_map(b'')

    def test_distinct_starts_unchanged(self):
        rows = [{'start': 0x1000, 'end': 0x1010},
                {'start': 0x2000, 'end': 0x2010}]
        with mock.patch.object(neighbor_statics, 'fde_extents',
                               return_value=(None, rows, None)):
            self.assertEqual(neighbor_statics.body_map(b''),
                             {0x1000: rows[0], 0x2000: rows[1]})


if __name__ == '__main__':
    unittest.main()
