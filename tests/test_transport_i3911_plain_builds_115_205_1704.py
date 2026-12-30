"""Regression: test_transport_i3911_plain_builds_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_transport_i3911_plain_builds_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['Cargo.lock', 'Cargo.toml', 'README.md', 'build.sh', 'cap/Cargo.toml', 'cap/src/lib.rs', 'cap/src/links_up.rs', 'cap/src/messages.rs', 'cases.json', 'compiled/plain.json', 'get/Cargo.toml', 'get/src/lib.rs', 'get/src/lz4.rs', 'get/src/traffic.rs', 'offline.log', 'placed.bin', 'records.json', 'register.py', 'rows.json', 'src/main.rs', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
