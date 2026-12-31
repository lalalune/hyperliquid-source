"""Regression: SHF_ALLOC filter test must pin exact read result."""
import unittest
from pathlib import Path
TARGET=Path(__file__).with_name('test_shf_alloc_latency_projection_static.py')
class ExactShfAllocTests(unittest.TestCase):
 def test_exact_tuple_and_refusals(self):
  src=TARGET.read_text(encoding="utf-8")
  self.assertIn('self.assertEqual(m.read(elf, 0x1000, 4), (0x100, b"\\x90" * 4))',src)
  self.assertIn("m.read(elf, 0x100e, 4)",src)
  self.assertNotIn("isinstance(res, tuple)",src)
  self.assertNotIn("(ValueError, KeyError)",src)
if __name__=="__main__": unittest.main()
