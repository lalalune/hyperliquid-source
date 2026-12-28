"""Regression: test_h2_single_io_packets_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_h2_single_io_packets_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.json', 'census.py', 'controls.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/lib.rs', 'harness/src/main.rs', 'licenses.json', 'offline.log']", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.json', 'census.py', 'controls.py', 'harness/https-client/Cargo.lock', 'harness/https-client/Cargo.toml', 'harness/https-client/src/lib.rs', 'harness/https-client/src/main.rs', 'harness/server/Cargo.lock', 'harness/server/Cargo.toml', 'harness/server/src/lib.rs', 'harness/server/src/main.rs', 'licenses.json', 'offline.log']", src)
if __name__ == "__main__":
    unittest.main()
