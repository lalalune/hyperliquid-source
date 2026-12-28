"""Regression: test_dex_registry_i3920_abstraction_wave4_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_dex_registry_i3920_abstraction_wave4_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/deps/Cargo.toml', 'harness/deps/src/lib.rs', 'harness/rl_inlined_rec/Cargo.toml', 'harness/rl_inlined_rec/src/main.rs', 'harness/rl_inlined_timed/Cargo.toml', 'harness/rl_inlined_timed/src/main.rs', 'harness/rl_rec/Cargo.toml', 'harness/rl_rec/src/main.rs', 'harness/rl_timed/Cargo.toml', 'harness/rl_timed/src/main.rs', 'offline.log', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
