"""Cross-module inventory extents must not overlap either.

The packets are the denominator of the published per-module progress:
counted extents must not overlap each other, or their bytes count
twice. The overlap check was per module, so an evm packet claiming
0x100..0x10a and a risk packet claiming 0x105..0x10f both counted,
double-counting 0x105..0x10a in the module denominators and in the
merged known-code total. Adjacent extents across modules, and the
same start/size merged across one module's mapped/owned packets,
must keep counting.
"""
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import catalogue

HEADER = 'start\tend\tsize\townership_status\n'


class CrossModuleOverlapTests(unittest.TestCase):
    def stage(self, folder, packet, row):
        path = Path(folder) / 'research/work-items' / packet
        path.mkdir(parents=True)
        (path / 'inventory.tsv').write_text(HEADER + row)

    def code(self, root):
        return catalogue.module_code(
            root, [{'id': 'evm'}, {'id': 'risk'}], {'windows': []})

    def test_overlapping_extents_across_modules_are_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            self.stage(folder, 'RE-011-node115-evm-mapped-inventory',
                       '0x100\t0x10a\t10\tevm_owned\n')
            self.stage(folder, 'RE-012-node115-risk-mapped-inventory',
                       '0x105\t0x10f\t10\trisk_owned\n')
            with self.assertRaisesRegex(ValueError,
                                        'overlaps another inventoried'):
                self.code(Path(folder))

    def test_same_extent_claimed_by_two_modules_is_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            self.stage(folder, 'RE-011-node115-evm-mapped-inventory',
                       '0x100\t0x10a\t10\tevm_owned\n')
            self.stage(folder, 'RE-012-node115-risk-mapped-inventory',
                       '0x100\t0x10a\t10\trisk_owned\n')
            with self.assertRaisesRegex(ValueError,
                                        'overlaps another inventoried'):
                self.code(Path(folder))

    def test_adjacent_extents_across_modules_still_count(self):
        with tempfile.TemporaryDirectory() as folder:
            self.stage(folder, 'RE-011-node115-evm-mapped-inventory',
                       '0x100\t0x10a\t10\tevm_owned\n')
            self.stage(folder, 'RE-012-node115-risk-mapped-inventory',
                       '0x10a\t0x114\t10\trisk_owned\n')
            self.assertEqual(self.code(Path(folder)),
                             {'evm': {0x100: (10, False)},
                              'risk': {0x10a: (10, False)}})


if __name__ == '__main__':
    unittest.main()
