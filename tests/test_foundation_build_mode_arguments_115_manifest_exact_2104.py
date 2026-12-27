"""Regression: test_foundation_build_mode_arguments_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_foundation_build_mode_arguments_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'build.sh', 'compare.py', 'extract.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/app/Cargo.toml', 'harness/app/src/main.rs', 'harness/base/Cargo.toml', 'harness/base/src/build_mode.rs', 'harness/base/src/lib.rs', 'harness/variants/asstr.rs', 'harness/variants/endstr.rs', 'harness/variants/inl.rs', 'harness/variants/into.rs', 'harness/variants/letexpr.rs', 'harness/variants/mutarg.rs', 'harness/variants/neg.rs', 'harness/variants/open_range.rs', 'harness/variants/pubfn.rs', 'harness/variants/rsplit_once.rs', 'harness/variants/shadow.rs', 'harness/variants/split_at.rs', 'harness/variants/strfrom.rs', 'harness/variants/to_string.rs', 'offline.log', 'ours.bin', 'records.json', 'sweep.sh']", src)
if __name__ == "__main__":
    unittest.main()
