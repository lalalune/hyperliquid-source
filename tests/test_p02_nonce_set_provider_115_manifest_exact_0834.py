"""Regression: test_p02_nonce_set_provider_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_p02_nonce_set_provider_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'README.md', 'bodies.bin', 'census.json', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/nonces/Cargo.toml', 'harness/nonces/src/lib.rs', 'harness/src/main.rs', 'offline.log', 'plan.json'}", src)

if __name__ == "__main__":
    unittest.main()
