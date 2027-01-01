import subprocess
import sys
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-005-node115-serialization-unwind-records/variant.py'
MARKER = 'hook.py produced no objects'
ABSENT = "            subprocess.run([sys.executable, '-B', str(PACKET / 'hook.py'), str(dump), str(dst / v['script'])] + extra,"
class UncheckedRunTest(unittest.TestCase):
    def test_fix_marker_present_and_old_pattern_gone(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn(MARKER, src)
        self.assertNotIn(ABSENT, src)
    def test_check_true_positive_control(self):
        # Positive control: a failing command is silent without check and
        # raises with check=True; captured stderr is available to report.
        cmd = [sys.executable, "-c", "import sys; sys.stderr.write('boom'); sys.exit(3)"]
        silent = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(silent.returncode, 3)
        self.assertEqual(silent.stderr, "boom")
        with self.assertRaises(subprocess.CalledProcessError):
            subprocess.run(cmd, capture_output=True, text=True, check=True)
if __name__ == "__main__":
    unittest.main()
