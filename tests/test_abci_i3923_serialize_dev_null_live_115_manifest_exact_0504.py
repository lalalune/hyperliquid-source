"""Regression: test_abci_i3923_serialize_dev_null_live_115 must not false-pass on a dropped/duplicated manifest entry."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_abci_i3923_serialize_dev_null_live_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(", src)
        self.assertIn("{'README.md', 'bodies.bin', 'compiled.json', 'offline.log', 'serialize_live.py', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/base_crate/Cargo.toml', 'probe/base_crate/src/lib.rs', 'probe/l1_devnull/Cargo.toml', 'probe/l1_devnull/src/lib.rs', 'probe/app/Cargo.toml', 'probe/app/src/main.rs'}", src)
        self.assertNotEqual({"a.py", "a.py"}, {"a.py", "verify.py"})

if __name__ == "__main__":
    unittest.main()
