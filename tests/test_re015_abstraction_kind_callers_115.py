import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    'abstraction_callers', ROOT / 'tools/re015_abstraction_kind_callers_115.py')
module = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(module)


class TestAbstractionKindCallers(unittest.TestCase):
    def test_exact_five_visitor_seven_call_census(self):
        report = module.extract(module.TARGET.read_bytes())
        self.assertEqual(report['total_direct_calls'], 7)
        self.assertEqual([row['direct_call_count'] for row in report['callers']],
                         [1, 1, 1, 2, 2])
        for group in report['callers']:
            for row in group['sites']:
                self.assertLessEqual(row['fde_start'], row['call_site'])
                self.assertLess(row['call_site'], row['fde_end'])

    def test_rejects_wrong_target_digest(self):
        with self.assertRaisesRegex(ValueError, 'target digest mismatch'):
            module.extract(b'not the pinned artifact')

    def test_rejects_non_exact_bytes_binary(self):
        class BytesSubclass(bytes):
            pass

        for bogus in (bytearray(b'not the pinned artifact'),
                      memoryview(b'not the pinned artifact'),
                      BytesSubclass(b'not the pinned artifact'),
                      'not the pinned artifact', None, 123):
            with self.subTest(type=type(bogus).__name__):
                with self.assertRaisesRegex(
                        ValueError, 'extract requires exact bytes binary'):
                    module.extract(bogus)

    def test_deleted_module_fields_refused(self):
        with self.assertRaisesRegex(ValueError, 'target digest mismatch'):
            module.extract(b'not the pinned artifact')
        for field in ('TARGET_SHA256', 'EXPECTED', 'sections',
                      'eh_frame_records'):
            saved = getattr(module, field)
            delattr(module, field)
            try:
                with self.assertRaisesRegex(ValueError, 'missing field'):
                    module.extract(b'not the pinned artifact')
            finally:
                setattr(module, field, saved)


if __name__ == '__main__':
    unittest.main()
