import sys
import tempfile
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


if __name__ == '__main__':
    unittest.main()
