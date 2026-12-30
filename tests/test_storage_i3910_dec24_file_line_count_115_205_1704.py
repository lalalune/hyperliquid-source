"""Regression: test_storage_i3910_dec24_file_line_count_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_storage_i3910_dec24_file_line_count_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'harness/base/build_mode.rs', 'harness/base/fu.rs', 'harness/base/lib.rs', 'harness/base/limited.rs', 'harness/base/shell.rs', 'harness/base/static_config.rs', 'harness/base/word.rs', 'harness/jem_shim.rs', 'harness/main.rs', 'offline.log', 'proposed-window.json', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
