import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))

import byte_progress


class RequireTests(unittest.TestCase):
    def test_require_reads_conditions_by_truth(self):
        # Evidence packets pass match objects, row lists and counts.
        for condition in (True, 1, 'match', [1]):
            byte_progress.require(condition, 'checked fact')
        for condition in (False, 0, '', None, []):
            with self.assertRaisesRegex(ValueError, 'checked fact'):
                byte_progress.require(condition, 'checked fact')
        # A measured value is a usable message.
        byte_progress.require(True, 348)
        with self.assertRaisesRegex(ValueError, '348'):
            byte_progress.require(False, 348)

        byte_progress.require(True, 'checked fact')
        with self.assertRaisesRegex(ValueError, 'checked fact'):
            byte_progress.require(False, 'checked fact')



class RequireSurrogate2045Test(unittest.TestCase):
    def test_require_refuses_surrogate_message_2045(self):
        # An exact str holding a lone surrogate passed the type
        # gate, so the refusal carried text that cannot be
        # written as UTF-8 instead of refusing the message.
        for ok in (True, False):
            with self.assertRaises(ValueError):
                byte_progress.require(ok, '\ud800')
        byte_progress.require(True, 'checked fact')


class StrictEvidenceJsonTests(unittest.TestCase):
    def test_load_registry_refuses_non_finite_and_non_object(self):
        for raw, pattern in (
                ('{"schema_version": 1, "x": NaN}', 'Non-JSON constant'),
                ('{"schema_version": 1, "x": Infinity}', 'Non-JSON constant'),
                ('{"schema_version": 1, "windows": [{"x": 1e999}]}',
                 'Non-finite number'),
                ('{"schema_version": 1, "windows": [{"x": -1e999}]}',
                 'Non-finite number'),
                ('[]', 'must be a JSON object'),
                ('{"schema_version": 1, "schema_version": 1}',
                 'Duplicate key')):
            with tempfile.TemporaryDirectory() as tmp:
                Path(tmp, 'reg.json').write_text(raw)
                with self.assertRaisesRegex(ValueError, pattern):
                    byte_progress.load_registry(tmp, 'reg.json')

    def test_load_registry_accepts_finite_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, 'reg.json').write_text(
                '{"schema_version": 1, "windows": [{"x": 1.5}]}')
            registry = byte_progress.load_registry(tmp, 'reg.json')
            self.assertEqual(registry['windows'], [{'x': 1.5}])

class RelocationKindTests(unittest.TestCase):
    def test_float_kind_is_not_a_recorded_relocation(self):
        # 2.0 in (2, ...) is True, so a JSON record spelling the kind
        # as a float used to mask its field exactly like the recorded
        # integer kind, although no writer emits that shape and every
        # sibling field already demands an exact int.
        source = bytes(range(16))
        target = bytearray(source)
        target[4:8] = b'\xff' * 4
        record = {'offset': 4, 'width': 4, 'kind': 2, 'addend': 0}
        result = byte_progress.compare(source, bytes(target), [record])
        self.assertTrue(result['relocation_qualified'])
        for kind in (2.0, 4.0, 23.0, True):
            with self.subTest(kind=kind):
                with self.assertRaisesRegex(
                        ValueError, 'Only recorded four-byte'):
                    byte_progress.compare(
                        source, bytes(target), [dict(record, kind=kind)])


if __name__ == '__main__':
    unittest.main()
