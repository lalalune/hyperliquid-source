"""Regression: test_node115_alloc_sweep_rows must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node115_alloc_sweep_rows.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['Cargo.lock', 'Cargo.toml', 'README.md', 'bodies.bin', 'gen.py', 'jobs.json', 'names.json', 'offline.log', 'rebuild.py', 'records.json', 'register.py', 'rust-toolchain.toml', 'src/bin/a20_w0.rs']", src)
if __name__ == "__main__":
    unittest.main()
