import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))

import run_tests


class EmptyOnlySelection(unittest.TestCase):
    def test_empty_only_selection_is_an_error(self):
        # An explicit empty --only selection (e.g. an unset variable
        # expanding away) used to select nothing and the run exited 0,
        # a green suite that attempted no test at all.
        with self.assertRaises(ValueError):
            run_tests.select_files([Path('tests/test_a.py')], only=[])

    def test_named_only_still_selects(self):
        files = [Path('tests/test_a.py'), Path('tests/test_b.py')]
        self.assertEqual(
            run_tests.select_files(files, only=['test_b.py']), [files[1]])

    def test_empty_shard_partition_still_selects_nothing(self):
        # A shard partition may legitimately hold no file when the
        # shard count exceeds the inventory; that stays a no-op.
        files = [Path('tests/test_a.py')]
        self.assertEqual(run_tests.select_files(files, shard=(2, 4)), [])


if __name__ == '__main__':
    unittest.main()
