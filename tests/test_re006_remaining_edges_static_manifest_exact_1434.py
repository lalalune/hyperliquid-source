"""Regression: test_re006_remaining_edges_static must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_re006_remaining_edges_static.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'frames.txt', 'panic_consumer_full_body_5c812d0_5c8136a_objdump.txt', 'panic_shim_len_full_body_1680e60_1680e72_objdump.txt', 'panic_shim_record_full_body_1680e80_1680eac_objdump.txt', 'panic_shim_rewrap_full_body_5c826c0_5c826dd_objdump.txt', 'panic_shim_tail_full_body_5c78380_5c78389_objdump.txt', 'records.json', 'sel_2bfb830_full_body_2bfb830_2bfbe1a_objdump.txt', 'sel_2bfbe20_full_body_2bfbe20_2bfc4d2_objdump.txt', 'sel_2bfd0c0_full_body_2bfd0c0_2bfd357_objdump.txt', 'sel_2c32960_full_body_2c32960_2c3323d_objdump.txt', 'sel_3bfa270_full_body_3bfa270_3bfa338_objdump.txt', 'sel_4215360_full_body_4215360_42155fb_objdump.txt', 'sel_54e2920_full_body_54e2920_54e3026_objdump.txt', 'sel_54e3030_full_body_54e3030_54e3736_objdump.txt', 'sel_54e3740_full_body_54e3740_54e3efc_objdump.txt', 'sel_54e3f00_full_body_54e3f00_54e46bc_objdump.txt', 'sel_54e5f90_full_body_54e5f90_54e624f_objdump.txt', 'sel_54e6250_full_body_54e6250_54e650f_objdump.txt', 'sel_54eeea0_full_body_54eeea0_54ef0a9_objdump.txt', 'sel_54ef0b0_full_body_54ef0b0_54ef2b9_objdump.txt', 'sel_5575680_full_body_5575680_5575f5d_objdump.txt', 'sel_5575f60_full_body_5575f60_557683d_objdump.txt']", src)
if __name__ == "__main__":
    unittest.main()
