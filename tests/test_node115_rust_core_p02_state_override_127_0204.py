"""Regression: test_node115_rust_core_p02_state_override must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node115_rust_core_p02_state_override.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'build.sh', 'census.json', 'census.py', 'control.py', 'control.sh', 'crate/Cargo.lock', 'crate/Cargo.toml', 'crate/src/main.rs', 'offline.log', 'plan.json', 'run.sh']", src)
if __name__ == "__main__":
    unittest.main()
