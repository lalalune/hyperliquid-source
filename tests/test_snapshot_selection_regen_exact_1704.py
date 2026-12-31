"""Regression: regeneration must pin the exact generated file set."""
import unittest
from pathlib import Path
TARGET=Path(__file__).with_name('test_snapshot_selection_static.py')
class ExactRegenerationTests(unittest.TestCase):
 def test_exact_generated_set_and_relocation_count(self):
  src=TARGET.read_text(encoding="utf-8")
  self.assertIn("generated={p.name for p in out.iterdir() if p.is_file()}",src)
  self.assertIn("self.assertEqual(generated,",src)
  self.assertIn("self.assertEqual(len(offsets),sec['size']//24)",src)
if __name__=="__main__": unittest.main()
