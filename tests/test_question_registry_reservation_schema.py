"""Reservation ledger schema_version must be the exact int 1 (#115).

validate_ownership_snapshot already enforces the exact int; the
reservation ledger used equality alone, so True and 1.0 -- which equal
1 in Python -- were accepted as schema_version 1 even though no writer
produces them.
"""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import question_registry


def ledger(schema_version):
    return {'schema_version': schema_version, 'coordinator': 'coord',
            'updated_at': '2026-01-01T00:00:00Z', 'grants': []}


class ReservationSchemaTests(unittest.TestCase):
    def test_exact_int_one_unchanged(self):
        data = ledger(1)
        self.assertIs(
            question_registry.validate_reservations(data, {'qcp-a'}), data)

    def test_bool_and_float_schema_refused(self):
        for bad in (True, 1.0, '1', None, 2):
            with self.subTest(schema_version=bad):
                with self.assertRaisesRegex(ValueError, 'schema_version 1'):
                    question_registry.validate_reservations(
                        ledger(bad), {'qcp-a'})


if __name__ == '__main__':
    unittest.main()
