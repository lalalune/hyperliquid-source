"""Regression: test_orderbook_p03_lifecycle_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_orderbook_p03_lifecycle_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'README.md', 'bindings.json', 'bodies.bin', 'book.rs', 'census.py', 'functions.json', 'offline.log', 'register.py', 'windows.json'}", src)

if __name__ == "__main__":
    unittest.main()
