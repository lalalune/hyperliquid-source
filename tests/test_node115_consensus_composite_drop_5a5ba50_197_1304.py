"""Regression: test_node115_consensus_composite_drop_5a5ba50 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node115_consensus_composite_drop_5a5ba50.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['Cargo.lock', 'Cargo.toml', 'README.md', 'candidate.objdump', 'links-up/Cargo.toml', 'links-up/src/lib.rs', 'offline.log', 'rebuild-clean-1.sha256', 'rebuild-clean-2.log', 'rebuild-clean-2.sha256', 'rebuild.py', 'rebuilt.hex', 'records.json', 'sender-arc-up/Cargo.toml', 'sender-arc-up/src/lib.rs', 'src/main.rs', 'target.objdump']", src)
if __name__ == "__main__":
    unittest.main()
