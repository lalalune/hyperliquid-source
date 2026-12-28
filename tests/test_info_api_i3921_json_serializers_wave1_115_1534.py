"""Regression: test_info_api_i3921_json_serializers_wave1_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_info_api_i3921_json_serializers_wave1_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['Cargo.lock', 'Cargo.toml', 'README.md', 'bodies.bin', 'comparison.json', 'src/lib.rs', 'src/main.rs', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
