import importlib.util
from types import MappingProxyType
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    'chain_callers', ROOT / 'tools/re015_chain_local_callers_115.py')
module = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(module)


class TestChainSerializerCallers(unittest.TestCase):
    def test_exact_direct_call_census_and_fde_ownership(self):
        report = module.extract(module.TARGET.read_bytes())
        self.assertEqual(report['total_direct_calls'], 52)
        self.assertEqual([row['direct_call_count'] for row in report['direct_callers']],
                         [17, 17, 18])
        for group in report['direct_callers']:
            for row in group['sites']:
                self.assertEqual(row['call_bytes'][:2], 'e8')
                self.assertLessEqual(row['fde_start'], row['call_site'])
                self.assertLess(row['call_site'], row['fde_end'])

    def test_rejects_wrong_target_digest(self):
        with self.assertRaisesRegex(ValueError, 'target digest mismatch'):
            module.extract(b'not the pinned artifact')


class TestPinnedCensus(unittest.TestCase):
    def test_expected_census_is_read_only(self):
        with self.assertRaises(TypeError):
            module.EXPECTED[0x2674b80] = ()
        with self.assertRaises(TypeError):
            module.EXPECTED[0x2674b80] += (0x1,)
        self.assertIsInstance(module.EXPECTED[0x2674b80], tuple)

    def test_extract_requires_exact_bytes(self):
        for bad in (bytearray(b'x'), 'x', None, 1):
            with self.assertRaises(ValueError):
                module.extract(bad)


class DeletedModuleFieldTests(unittest.TestCase):
    def test_deleted_module_fields_refused(self):
        for field in ('TARGET_SHA256', 'EXPECTED', 'sections', 'eh_frame_records'):
            saved = getattr(module, field)
            delattr(module, field)
            try:
                with self.assertRaisesRegex(ValueError, 'missing field'):
                    module.extract(b'')
            finally:
                setattr(module, field, saved)


class TamperedStateTests(unittest.TestCase):
    def _extract_with(self, field, value):
        saved = getattr(module, field)
        setattr(module, field, value)
        try:
            with self.assertRaises(ValueError):
                module.extract(b'')
        finally:
            setattr(module, field, saved)

    def test_empty_census_refused(self):
        # An empty census must not vacuously "verify" zero direct calls.
        self._extract_with('EXPECTED', MappingProxyType({}))
        self._extract_with('EXPECTED', {})
        self._extract_with('EXPECTED', MappingProxyType({0x2674b80: ()}))

    def test_non_qword_census_addresses_refused(self):
        for bad in ({True: (0x1,)}, {0x1: (True,)}, {0x1: (0x2, 0x2)},
                    {0x1: (0x3, 0x2)}, {0x1: [0x2]}, {2 ** 64: (0x1,)},
                    {0x1: (2 ** 64,)}, {0: (0x1,)}, {0x1: (0,)}):
            self._extract_with('EXPECTED', MappingProxyType(bad))

    def test_bad_digest_and_helpers_refused(self):
        for bad in (None, b'0' * 64, '0' * 63, 'A' * 64, 'z' * 64):
            self._extract_with('TARGET_SHA256', bad)
        self._extract_with('sections', None)
        self._extract_with('eh_frame_records', None)

    def test_valid_state_still_reaches_digest_check(self):
        with self.assertRaisesRegex(ValueError, 'target digest mismatch'):
            module.extract(b'not the pinned artifact')


if __name__ == '__main__':
    unittest.main()
