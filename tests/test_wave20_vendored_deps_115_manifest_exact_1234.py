"""Regression: test_wave20_vendored_deps_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_wave20_vendored_deps_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bin_w20/Cargo.toml', 'harness/bin_w20/src/main.rs', 'harness/bin_w20b/Cargo.toml', 'harness/bin_w20b/src/main.rs', 'harness/bin_w20c/Cargo.toml', 'harness/bin_w20c/src/main.rs', 'harness/bin_w20f/Cargo.toml', 'harness/bin_w20f/src/main.rs', 'harness/bin_w20g/Cargo.toml', 'harness/bin_w20g/src/main.rs', 'harness/bin_w20h/Cargo.toml', 'harness/bin_w20h/src/main.rs', 'harness/bin_w20j/Cargo.toml', 'harness/bin_w20j/src/main.rs', 'harness/lib_w20/Cargo.toml', 'harness/lib_w20/src/lib.rs', 'harness/lib_w20b/Cargo.toml', 'harness/lib_w20b/src/lib.rs', 'harness/lib_w20c/Cargo.toml', 'harness/lib_w20c/src/lib.rs', 'harness/lib_w20f/Cargo.toml', 'harness/lib_w20f/src/lib.rs', 'harness/lib_w20g/Cargo.toml', 'harness/lib_w20g/src/lib.rs', 'harness/lib_w20h/Cargo.toml', 'harness/lib_w20h/src/lib.rs', 'harness/lib_w20j/Cargo.toml', 'harness/lib_w20j/src/lib.rs', 'licenses.json', 'windows.json']", src)

if __name__ == "__main__":
    unittest.main()
