import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'tests/test_action_dispatch_timed_recording_account_wrappers_wave1_115.py'
MARKER = "encoding='utf-8'"
ABSENT = '.read_text()'
class FixTest(unittest.TestCase):
    def test_marker_present_and_old_pattern_gone(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn(MARKER, src)
        self.assertNotIn(ABSENT, src)
    def test_positive_control(self):
        raw='caf\u00e9 \u2014 ok'.encode('utf-8'); self.assertRaises(UnicodeDecodeError,raw.decode,'ascii'); self.assertEqual(raw.decode('utf-8'),'caf\u00e9 \u2014 ok')
if __name__ == "__main__":
    unittest.main()
