"""Regression: test_extended_error_slots must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_extended_error_slots.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'forwarder_30_source.objdump.txt', 'forwarder_48_cause.objdump.txt', 'records.json', 'slot_38_type_id.objdump.txt', 'slot_40_description.objdump.txt', 'slot_50_provide.objdump.txt', 'wrapper_discriminator.objdump.txt']", src)
if __name__ == "__main__":
    unittest.main()
