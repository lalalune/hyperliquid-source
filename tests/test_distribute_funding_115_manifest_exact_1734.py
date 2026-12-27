"""Regression: test_distribute_funding_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_distribute_funding_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['../../../src/exchange/tests/data/distribute_funding_115.tsv', '../../../src/exchange/tests/data/distribute_funding_btree_115.tsv', '../../../src/exchange/tests/data/distribute_funding_through_115.tsv', '../../../src/exchange/tests/data/distribute_funding_two_115.tsv', '../../../src/exchange/tests/distribute_funding_115.rs', '../../../tests/test_distribute_funding_115.py', 'README.md', 'btree.log', 'btree.py', 'da.py', 'distribute.log', 'distribute.py', 'rust.log', 'static.sh', 'static.txt', 'two.log', 'two.py']", src)
if __name__ == "__main__":
    unittest.main()
