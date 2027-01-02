import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'tools/catalogue.py'
MARKER = 'key=lambda r: (-r[0], r[1])'
ABSENT = 'sorted(rows, key=lambda r: -r[0])'
class FixTest(unittest.TestCase):
    def test_marker_present_and_old_pattern_gone(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn(MARKER, src)
        self.assertNotIn(ABSENT, src)
    def test_positive_control(self):
        rows=[(50.0,'| zeta |'),(50.0,'| alpha |'),(90.0,'| mid |')]; self.assertNotEqual(sorted(rows,key=lambda r:-r[0]),sorted(reversed(rows),key=lambda r:-r[0])); key=lambda r:(-r[0],r[1]); self.assertEqual(sorted(rows,key=key),sorted(reversed(rows),key=key)); self.assertEqual([r[1] for r in sorted(rows,key=key)],['| mid |','| alpha |','| zeta |'])
if __name__ == "__main__":
    unittest.main()
