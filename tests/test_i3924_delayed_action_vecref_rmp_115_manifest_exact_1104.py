"""Regression: test_i3924_delayed_action_vecref_rmp_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_i3924_delayed_action_vecref_rmp_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'crate/Cargo.lock', 'crate/Cargo.toml', 'crate/dt/Cargo.toml', 'crate/dt/src/lib.rs', 'crate/src/main.rs', 'offline.log', 'probe.log', 'records.json', 'spec.json', 'verify.py']", src)

if __name__ == "__main__":
    unittest.main()
