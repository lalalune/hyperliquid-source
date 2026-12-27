"""Regression: test_foundation_par_filter_map_warning_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_foundation_par_filter_map_warning_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'formatter.bin', 'formatters.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/app/Cargo.toml', 'harness/app/src/main.rs', 'harness/global_constants/Cargo.toml', 'harness/global_constants/src/aws_name.rs', 'harness/global_constants/src/chain.rs', 'harness/global_constants/src/lib.rs', 'harness/global_constants/src/static_config.rs', 'harness/pfm/Cargo.toml', 'harness/pfm/src/lib.rs', 'harness/pfm/src/limited_display.rs', 'offline.log', 'ours.bin', 'ours.json', 'records.json', 'variants.py', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
