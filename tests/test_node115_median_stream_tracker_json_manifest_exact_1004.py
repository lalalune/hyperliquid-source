"""Regression: test_node115_median_stream_tracker_json must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node115_median_stream_tracker_json.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['Cargo.lock', 'Cargo.toml', 'README.md', 'bodies.bin', 'census.json', 'compare.py', 'plan.json', 'src/main.rs', 'src/structs.rs']", src)
if __name__ == "__main__":
    unittest.main()
