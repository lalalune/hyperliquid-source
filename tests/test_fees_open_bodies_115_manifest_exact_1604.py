"""Regression: test_fees_open_bodies_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_fees_open_bodies_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]" if "self.assertEqual(sorted(line.split" in src else "assert sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'cases.json', 'compare.py', 'objects/237c590.o', 'objects/297b000.o', 'objects/2bed270.o', 'objects/4e386d0.o', 'offline.log', 'reader/Cargo.lock', 'reader/Cargo.toml', 'reader/l1/Cargo.toml', 'reader/l1/src/lib.rs', 'reader/l1/src/schedule.rs', 'reader/src/main.rs', 'reader/src/reader.rs', 'reassess/Cargo.lock', 'reassess/Cargo.toml', 'reassess/outside/Cargo.toml', 'reassess/outside/src/lib.rs', 'reassess/src/main.rs', 'reassess/src/reassess.rs', 'reassess/src/users.rs', 'reassess/src/wei.rs', 'results.json', 'sint/Cargo.lock', 'sint/Cargo.toml', 'sint/src/main.rs']", src)
if __name__ == "__main__":
    unittest.main()
