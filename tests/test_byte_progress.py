import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))

import byte_progress


class RequireExactTests(unittest.TestCase):
    def test_require_exact_bool_and_str(self):
        for condition in (1, 0, 'false', '', None, [1]):
            with self.assertRaisesRegex(ValueError, 'exact bool'):
                byte_progress.require(condition, 'checked fact')
        for message in (123, None, b'x'):
            with self.assertRaisesRegex(ValueError, 'exact str'):
                byte_progress.require(True, message)
        byte_progress.require(True, 'checked fact')
        with self.assertRaisesRegex(ValueError, 'checked fact'):
            byte_progress.require(False, 'checked fact')


class CompareKindExactTests(unittest.TestCase):
    def test_compare_rejects_float_relocation_kind(self):
        # A float kind (4.0, as JSON parses it) hash-equals the int
        # kind in the membership test, so it masked the field as
        # PLT32/PC32/GOTPCREL/TPOFF32 even though offset, width and
        # addend already require exact ints.
        source = target = b'\x00' * 16
        for kind in (2.0, 4.0, 9.0, 23.0):
            row = {'offset': 0, 'width': 4, 'kind': kind, 'addend': 0}
            with self.assertRaisesRegex(ValueError, 'four-byte'):
                byte_progress.compare(source, target, [row])
        row = {'offset': 0, 'width': 4, 'kind': 4, 'addend': 0}
        self.assertEqual(
            byte_progress.compare(source, target, [row])['relocation_bytes'], 4)


if __name__ == '__main__':
    unittest.main()
