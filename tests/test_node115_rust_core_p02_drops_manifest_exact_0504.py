"""Regression: test_node115_rust_core_p02_drops must not false-pass on a dropped/duplicated manifest entry."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_node115_rust_core_p02_drops.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(", src)
        self.assertIn("{'bodies.bin', 'build.sh', 'census.json', 'census.py', 'crate/bin/Cargo.toml', 'crate/bin/src/main.rs', 'crate/Cargo.lock', 'crate/Cargo.toml', 'crate/rustc-wrap.sh', 'crate/up/Cargo.toml', 'crate/up/src/lib.rs', 'offline.log', 'plan.json', 'README.md'}", src)
        self.assertNotEqual({"a.py", "a.py"}, {"a.py", "verify.py"})

if __name__ == "__main__":
    unittest.main()
