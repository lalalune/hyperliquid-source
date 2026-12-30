"""Regression: test_risk_book_status_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_risk_book_status_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['research/work-items/RE-007-node115-risk-book-status/README.md', 'research/work-items/RE-007-node115-risk-book-status/bodies.bin', 'research/work-items/RE-007-node115-risk-book-status/callers.py', 'research/work-items/RE-007-node115-risk-book-status/cfi.sh', 'research/work-items/RE-007-node115-risk-book-status/cfi_compare.py', 'research/work-items/RE-007-node115-risk-book-status/decode_location.py', 'research/work-items/RE-007-node115-risk-book-status/inputs/d99de045904ffc-target_vectors.rs.txt', 'research/work-items/RE-007-node115-risk-book-status/offline.log', 'research/work-items/RE-007-node115-risk-book-status/packet.json', 'research/work-items/RE-007-node115-risk-book-status/records.json', 'research/work-items/RE-007-node115-risk-book-status/register.py', 'research/work-items/RE-007-node115-risk-book-status/verify.py', 'src/node115-risk-book-status/Cargo.lock', 'src/node115-risk-book-status/Cargo.toml', 'src/node115-risk-book-status/README.md', 'src/node115-risk-book-status/src/main.rs', 'tests/test_risk_book_status_115.py']", src)
if __name__ == "__main__":
    unittest.main()
