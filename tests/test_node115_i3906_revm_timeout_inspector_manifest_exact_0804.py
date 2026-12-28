"""Regression: test_node115_i3906_revm_timeout_inspector must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node115_i3906_revm_timeout_inspector.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'build.sh', 'callees.py', 'census.json', 'census.py', 'offline.log', 'plan.json', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/src/main.rs']", src)
if __name__ == "__main__":
    unittest.main()
