"""Data windows are registry windows for census sole ownership."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from census_evidence import owned_repeat_extents  # noqa: E402


def code(wid, start, end):
    return {'id': wid, 'target': 'node115', 'start': start, 'end': end,
            'target_body_sha256': 'a' * 64}


def data(wid, address, size):
    return {'id': wid, 'target': 'node115', 'address': address, 'size': size,
            'section': '.rodata', 'target_body_sha256': 'b' * 64}


class CensusDataWindowsTests(unittest.TestCase):
    def extents(self, registry):
        return owned_repeat_extents(ROOT, registry, 'node115-mine-')

    def test_overlapping_data_window_blocks_sole_ownership(self):
        registry = {'windows': [code('node115-mine-10', 0x10, 0x20)],
                    'data_windows': [data('node115-data-18', 0x18, 0x10)]}
        self.assertEqual(self.extents(registry), {})

    def test_adjacent_data_window_still_allows_the_repeat(self):
        registry = {'windows': [code('node115-mine-10', 0x10, 0x20)],
                    'data_windows': [data('node115-data-20', 0x20, 0x10)]}
        self.assertEqual(self.extents(registry), {(0x10, 0x20): 'a' * 64})

    def test_own_data_window_is_not_a_repeat_extent(self):
        registry = {'windows': [],
                    'data_windows': [data('node115-mine-data', 0x10, 0x10)]}
        self.assertEqual(self.extents(registry), {})

    def test_data_row_reusing_a_code_id_is_refused(self):
        registry = {'windows': [code('node115-mine-10', 0x10, 0x20)],
                    'data_windows': [data('node115-mine-10', 0x40, 0x10)]}
        with self.assertRaisesRegex(ValueError, 'duplicate window id'):
            self.extents(registry)


if __name__ == '__main__':
    unittest.main()
