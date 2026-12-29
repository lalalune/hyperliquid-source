"""Regression: test_serialization_vec_writer_twins_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_serialization_vec_writer_twins_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'fde_packet.py', 'harness/chunks.rs', 'harness/enum_order.rs', 'harness/enum_plain.rs', 'harness/lib.rs', 'harness/lib_enum_order.rs', 'harness/lib_enum_plain.rs', 'harness/state_record.rs', 'offline.log', 'rebuild.py', 'records.json']", src)
if __name__ == "__main__":
    unittest.main()
