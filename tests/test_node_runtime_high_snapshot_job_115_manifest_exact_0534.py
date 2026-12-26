"""Regression: test_node_runtime_high_snapshot_job_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_node_runtime_high_snapshot_job_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'README.md', 'bodies.bin', 'model/Cargo.lock', 'model/Cargo.toml', 'model/src/main.rs', 'offline.log', 'records.json', 'verify.py'}", src)

if __name__ == "__main__":
    unittest.main()
