import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    'checked_read32_caller', ROOT / 'tools/re001_checked_read32_caller_output_115.py')
module = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(module)


class TestCheckedRead32CallerOutput(unittest.TestCase):
    def test_tag_branch_wraps_distinct_helper_byte_ranges(self):
        report = module.extract(module.TARGET.read_bytes())
        self.assertEqual(report['tag_1_result']['payload_source'], 'helper output bytes [8,40)')
        self.assertEqual(report['other_result']['payload_source'], 'helper output bytes [1,33)')
        self.assertEqual(report['caller_fde'], {'start': 0x4e182e0, 'end': 0x4e18353})

    def test_rejects_wrong_target_digest(self):
        with self.assertRaisesRegex(ValueError, 'target digest mismatch'):
            module.extract(b'not the pinned artifact')


class TestPinnedInstructions(unittest.TestCase):
    def test_instruction_census_is_read_only(self):
        # Deleting entries used to skip their byte checks while the
        # report still claimed the tag/payload wrapping they pin.
        with self.assertRaises(TypeError):
            del module.INSTRUCTIONS[0x4e18348]
        with self.assertRaises(TypeError):
            module.INSTRUCTIONS[0x4e182ed] = 'e800000000'

    def test_extract_requires_exact_bytes(self):
        for bad in (bytearray(b'x'), 'x', None, 1):
            with self.assertRaises(ValueError):
                module.extract(bad)


class DeletedModuleFieldTests(unittest.TestCase):
    def test_deleted_module_fields_refused(self):
        # A deleted pinned field used to crash extract() with a raw
        # NameError instead of the ValueError refusal used for every
        # other malformed input (cf. sibling #115 caller modules).
        for field in ('TARGET_SHA256', 'INSTRUCTIONS', 'CALL_SITE',
                      'HELPER', 'FDE', 'sections', 'eh_frame_records'):
            saved = getattr(module, field)
            delattr(module, field)
            try:
                with self.assertRaisesRegex(ValueError, 'missing field'):
                    module.extract(b'')
            finally:
                setattr(module, field, saved)


if __name__ == '__main__':
    unittest.main()
