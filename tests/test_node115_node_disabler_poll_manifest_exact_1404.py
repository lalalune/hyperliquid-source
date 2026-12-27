"""Regression: test_node115_node_disabler_poll must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node115_node_disabler_poll.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'build.sh', 'model/ctx.rs', 'model/lib.rs', 'model/main.rs', 'records.json', 'request-drop.hex', 'validation.txt', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
