"""Regression: test_node115_server_is_node_ip must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node115_server_is_node_ip.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'controls.tsv', 'facts.tsv', 'rust-controls-164-rows.log', 'rust-controls-184-rows.log', 'rust-controls-202-rows.log', 'rust-controls-58-rows.log', 'rust-controls-94-rows.log', 'rust-controls-original-rows.log', 'rust-controls.log', 'rust_controls.py', 'vectors.tsv', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
