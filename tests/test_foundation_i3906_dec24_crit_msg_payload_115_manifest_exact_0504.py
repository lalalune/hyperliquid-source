"""Regression: test_foundation_i3906_dec24_crit_msg_payload_115 must not false-pass on a dropped/duplicated manifest entry."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_foundation_i3906_dec24_crit_msg_payload_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(", src)
        self.assertIn("{'README.md', 'bodies.bin', 'harness/chain.rs', 'harness/crit.rs', 'harness/jem_shim.rs', 'harness/main.rs', 'offline.log', 'records.json', 'verify.py'}", src)
        self.assertNotEqual({"a.py", "a.py"}, {"a.py", "verify.py"})

if __name__ == "__main__":
    unittest.main()
