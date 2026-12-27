"""Regression: test_i11389_spawn_forever_stage_p09_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_i11389_spawn_forever_stage_p09_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'bodies.json', 'build.py', 'census.json', 'config.json', 'harness/Cargo.lock', 'harness/Cargo.toml.in', 'harness/base-probe.rs', 'harness/src/main.rs', 'offline.log', 'verify.py']", src)

if __name__ == "__main__":
    unittest.main()
