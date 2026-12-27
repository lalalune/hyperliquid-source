"""Regression: test_risk_book_chain_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_risk_book_chain_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['research/work-items/RE-007-node115-risk-book-chain/README.md', 'research/work-items/RE-007-node115-risk-book-chain/bodies.bin', 'research/work-items/RE-007-node115-risk-book-chain/callers.py', 'research/work-items/RE-007-node115-risk-book-chain/cfi.sh', 'research/work-items/RE-007-node115-risk-book-chain/cfi_compare.py', 'research/work-items/RE-007-node115-risk-book-chain/offline.log', 'research/work-items/RE-007-node115-risk-book-chain/packet.json', 'research/work-items/RE-007-node115-risk-book-chain/records.json', 'research/work-items/RE-007-node115-risk-book-chain/register.py', 'research/work-items/RE-007-node115-risk-book-chain/verify.py', 'src/node115-risk-book-chain/Cargo.lock', 'src/node115-risk-book-chain/Cargo.toml', 'src/node115-risk-book-chain/README.md', 'src/node115-risk-book-chain/src/main.rs', 'src/node115-risk-book-chain/tests/target_vectors.rs', 'tests/test_risk_book_chain_115.py']", src)
if __name__ == "__main__":
    unittest.main()
