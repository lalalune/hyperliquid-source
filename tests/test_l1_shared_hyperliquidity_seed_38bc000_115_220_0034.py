"""Regression: test_l1_shared_hyperliquidity_seed_38bc000_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_l1_shared_hyperliquidity_seed_38bc000_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['../../../src/l1-shared/src/hyperliquidity/registry.rs', '../../../src/l1-shared/tests/seed_registry_115.rs', 'README.md', 'bodies.bin', 'census.json', 'harness/error.rs', 'harness/main.rs', 'harness/seed.rs', 'offline.log', 'operand-bodies.json', 'operands.py', 'operands.tsv', 'registry-paths.tsv', 'registry.log', 'registry.py', 'registry.tsv', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
