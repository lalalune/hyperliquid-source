"""Regression: test_risk_book_lookups_115.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_risk_book_lookups_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['research/work-items/RE-007-node115-risk-book-lookups/README.md', 'research/work-items/RE-007-node115-risk-book-lookups/bodies.bin', 'research/work-items/RE-007-node115-risk-book-lookups/callers.py', 'research/work-items/RE-007-node115-risk-book-lookups/cfi.sh', 'research/work-items/RE-007-node115-risk-book-lookups/cfi_compare.py', 'research/work-items/RE-007-node115-risk-book-lookups/compare.py', 'research/work-items/RE-007-node115-risk-book-lookups/diff.sh', 'research/work-items/RE-007-node115-risk-book-lookups/offline.log', 'research/work-items/RE-007-node115-risk-book-lookups/packet.json', 'research/work-items/RE-007-node115-risk-book-lookups/records.json', 'research/work-items/RE-007-node115-risk-book-lookups/register.py', 'research/work-items/RE-007-node115-risk-book-lookups/scan.sh', 'research/work-items/RE-007-node115-risk-book-lookups/variants.py', 'research/work-items/RE-007-node115-risk-book-lookups/verify.py', 'src/node115-risk-book-lookups/Cargo.lock', 'src/node115-risk-book-lookups/Cargo.toml', 'src/node115-risk-book-lookups/README.md', 'src/node115-risk-book-lookups/src/main.rs', 'src/node115-risk-book-lookups/tests/target_vectors.rs', 'tests/test_risk_book_lookups_115.py']", src)
if __name__ == "__main__":
    unittest.main()
