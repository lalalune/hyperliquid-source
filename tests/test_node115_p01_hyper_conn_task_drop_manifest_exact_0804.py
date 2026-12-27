"""Regression: test_node115_p01_hyper_conn_task_drop must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_node115_p01_hyper_conn_task_drop.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'README.md', 'bodies.bin', 'build.sh', 'offline.log', 'pack.py', 'windows.json'}", src)

if __name__ == "__main__":
    unittest.main()
