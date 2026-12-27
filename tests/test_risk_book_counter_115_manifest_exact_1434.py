"""Regression: test_risk_book_counter_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_risk_book_counter_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]" if "self.assertEqual(sorted(line.split" in src else "assert sorted(line.split(None, 1)[1]", src)
        self.assertIn("['research/work-items/RE-007-node115-risk-book-counter/README.md', 'research/work-items/RE-007-node115-risk-book-counter/bodies.bin', 'research/work-items/RE-007-node115-risk-book-counter/callers.py', 'research/work-items/RE-007-node115-risk-book-counter/cfi.sh', 'research/work-items/RE-007-node115-risk-book-counter/cfi_compare.py', 'research/work-items/RE-007-node115-risk-book-counter/decode_location.py', 'research/work-items/RE-007-node115-risk-book-counter/offline.log', 'research/work-items/RE-007-node115-risk-book-counter/packet.json', 'research/work-items/RE-007-node115-risk-book-counter/records.json', 'research/work-items/RE-007-node115-risk-book-counter/register.py', 'research/work-items/RE-007-node115-risk-book-counter/verify.py', 'src/node115-risk-book-counter/Cargo.lock', 'src/node115-risk-book-counter/Cargo.toml', 'src/node115-risk-book-counter/README.md', 'src/node115-risk-book-counter/src/main.rs', 'src/node115-risk-book-counter/tests/target_vectors.rs', 'tests/test_risk_book_counter_115.py']", src)
if __name__ == "__main__":
    unittest.main()
