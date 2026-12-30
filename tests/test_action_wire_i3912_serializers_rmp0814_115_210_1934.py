"""Regression: test_action_wire_i3912_serializers_rmp0814_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_action_wire_i3912_serializers_rmp0814_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/bin/compact.rs', 'harness/src/bin/extra_writers.rs', 'harness/src/bin/indented.rs', 'harness/src/bin/named.rs', 'harness/src/bin/owned.rs', 'harness/src/bin/pretty.rs', 'harness/src/bin/shared.rs', 'harness/src/bin/wide.rs', 'harness/src/main.rs', 'offline.log', 'rebuild.py', 'records.json']", src)
if __name__ == "__main__":
    unittest.main()
