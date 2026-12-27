"""Regression: test_dex_registry_i3920_abstraction_wave5_115.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_dex_registry_i3920_abstraction_wave5_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bole_deps/Cargo.toml', 'harness/bole_deps/src/lib.rs', 'harness/deps/Cargo.toml', 'harness/deps/src/lib.rs', 'harness/reset_noop_timed/Cargo.toml', 'harness/reset_noop_timed/src/main.rs', 'harness/reset_rec/Cargo.toml', 'harness/reset_rec/src/main.rs', 'harness/s2_rec/Cargo.toml', 'harness/s2_rec/src/main.rs', 'harness/s2_timed/Cargo.toml', 'harness/s2_timed/src/main.rs', 'offline.log', 'records.json', 'verify.py']", src)

if __name__ == "__main__":
    unittest.main()
