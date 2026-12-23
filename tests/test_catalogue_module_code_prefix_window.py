"""A registered window covering only a function's prefix must not drop
the rest of the inventoried function from module progress.

module_code already kept the uncovered remainder when a window covered a
suffix or an interior slice; a window starting exactly at the function's
start skipped the inventory row whole, so the denominator lost every
byte past the window and the matched share read too high.
"""
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import catalogue

PACKET = 'RE-011-node115-evm-mapped-inventory'
TSV = ('start\tend\tsize\townership_status\n'
       '0x200\t0x210\t16\tevm_owned\n')


def window(start, size, qualified=True):
    return {'target': 'node115', 'component': 'evm', 'start': start,
            'bytes': size, 'relocation_qualified': qualified}


class PrefixWindowTests(unittest.TestCase):
    def code(self, windows):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            packet = root / 'research/work-items' / PACKET
            packet.mkdir(parents=True)
            (packet / 'inventory.tsv').write_text(TSV)
            return catalogue.module_code(
                root, [{'id': 'evm'}], {'windows': list(windows)})

    def test_matched_prefix_leaves_the_rest_of_the_function(self):
        self.assertEqual(self.code([window(0x200, 6)])['evm'],
                         {0x200: (6, True), 0x206: (10, False)})

    def test_prefix_and_interior_windows_leave_only_the_gaps(self):
        self.assertEqual(
            self.code([window(0x200, 4), window(0x20a, 2)])['evm'],
            {0x200: (4, True), 0x20a: (2, True), 0x204: (10, False)})

    def test_exact_window_still_counts_once(self):
        self.assertEqual(self.code([window(0x200, 16)])['evm'],
                         {0x200: (16, True)})

    def test_window_at_start_running_past_the_end_is_refused(self):
        with self.assertRaisesRegex(ValueError,
                                    'overlaps a registered window'):
            self.code([window(0x200, 20)])


if __name__ == '__main__':
    unittest.main()
