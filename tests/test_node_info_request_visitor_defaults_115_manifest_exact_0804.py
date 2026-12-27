"""Regression: test_node_info_request_visitor_defaults_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_node_info_request_visitor_defaults_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'bodies.bin', 'census.json', 'census.py', 'harness/bin/Cargo.toml', 'harness/bin/src/main.rs', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/lib/Cargo.toml', 'harness/lib/src/lib.rs', 'offline.log', 'README.md'}", src)

if __name__ == "__main__":
    unittest.main()
