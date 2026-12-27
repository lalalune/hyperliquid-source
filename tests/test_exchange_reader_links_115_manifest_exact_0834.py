"""Regression: test_exchange_reader_links_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_exchange_reader_links_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'README.md', 'build.sh', 'comparison.json', 'extract.py', 'offline.log', 'placed.bin', 'previous.json', 'rebuild.py', 'select.py', 'symbols.json'}", src)

if __name__ == "__main__":
    unittest.main()
