"""Regression: test_risk_position_readers_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_risk_position_readers_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['research/work-items/RE-007-node115-risk-position-readers/README.md', 'research/work-items/RE-007-node115-risk-position-readers/bodies.bin', 'research/work-items/RE-007-node115-risk-position-readers/comparison.txt', 'research/work-items/RE-007-node115-risk-position-readers/packet.json', 'research/work-items/RE-007-node115-risk-position-readers/records.json', 'research/work-items/RE-007-node115-risk-position-readers/register.py', 'research/work-items/RE-007-node115-risk-position-readers/target-disassembly.txt', 'research/work-items/RE-007-node115-risk-position-readers/verify.py', 'src/node115-risk-position-readers/Cargo.lock', 'src/node115-risk-position-readers/Cargo.toml', 'src/node115-risk-position-readers/README.md', 'src/node115-risk-position-readers/main.rs', 'src/node115-risk-position-readers/opaque/Cargo.toml', 'src/node115-risk-position-readers/opaque/lib.rs', 'tests/test_risk_position_readers_115.py']", src)
if __name__ == "__main__":
    unittest.main()
