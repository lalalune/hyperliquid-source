"""Exact qword window gates for the #115 L1 shared-window cross-check helper."""
import unittest

from l1_shared_windows import _validate_records, original_rows


def record(**overrides):
    row = {'start': 0x38d2b00, 'end': 0x38d2b10, 'source_offset': 0}
    row.update(overrides)
    return row


class ValidateRecords(unittest.TestCase):
    def test_accepts_exact_qword_window(self):
        _validate_records([record()])
        _validate_records([record(start=0, end=1 << 64, source_offset=7)])

    def test_rejects_float_bool_and_int_subclass_aliases(self):
        class Sub(int):
            pass

        for bad in (float(0x38d2b00), True, Sub(0x38d2b00), '0x38d2b00', None):
            with self.assertRaises(ValueError):
                _validate_records([record(start=bad)])
        with self.assertRaises(ValueError):
            _validate_records([record(source_offset=True)])

    def test_rejects_out_of_range_windows(self):
        for overrides in ({'start': -1}, {'end': 0x38d2b00},
                          {'start': 0x38d2b10, 'end': 0x38d2b00},
                          {'end': (1 << 64) + 1}, {'source_offset': -1}):
            with self.assertRaises(ValueError):
                _validate_records([record(**overrides)])

    def test_rejects_duplicate_start_and_non_exact_containers(self):
        with self.assertRaises(ValueError):
            _validate_records([record(), record(end=0x38d2c00)])
        with self.assertRaises(ValueError):
            _validate_records((record(),))

    def test_rejects_missing_or_non_exact_str_keys(self):
        for key in ('start', 'end', 'source_offset'):
            row = record(); del row[key]
            with self.assertRaises(ValueError):
                _validate_records([row])
        class Sub(str):
            pass
        row = record(); row[Sub('start')] = row.pop('start')
        with self.assertRaises(ValueError):
            _validate_records([row])

    def test_entry_point_gates_before_any_file_access(self):
        with self.assertRaises(ValueError):
            original_rows(None, None, 'base',
                          [record(start=float(0x38d2b00))], {})


if __name__ == '__main__':
    unittest.main()
