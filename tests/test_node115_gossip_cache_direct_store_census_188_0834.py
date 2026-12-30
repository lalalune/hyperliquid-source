"""Regression: test_node115_gossip_cache_direct_store_census must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node115_gossip_cache_direct_store_census.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'groups.tsv', 'objdump-candidates.txt', 'offline-log.txt', 'records.json', 'scan.py', 'sites.tsv']", src)
if __name__ == "__main__":
    unittest.main()
