"""Regression: test_risk_ntl_value_readers_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_risk_ntl_value_readers_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['research/work-items/RE-007-node115-risk-ntl-value-readers/README.md', 'research/work-items/RE-007-node115-risk-ntl-value-readers/bodies.bin', 'research/work-items/RE-007-node115-risk-ntl-value-readers/comparison.txt', 'research/work-items/RE-007-node115-risk-ntl-value-readers/packet.json', 'research/work-items/RE-007-node115-risk-ntl-value-readers/records.json', 'research/work-items/RE-007-node115-risk-ntl-value-readers/register.py', 'research/work-items/RE-007-node115-risk-ntl-value-readers/target-disassembly.txt', 'research/work-items/RE-007-node115-risk-ntl-value-readers/verify.py', 'src/node115-risk-ntl-value-readers/Cargo.lock', 'src/node115-risk-ntl-value-readers/Cargo.toml', 'src/node115-risk-ntl-value-readers/README.md', 'src/node115-risk-ntl-value-readers/main.rs', 'src/node115-risk-ntl-value-readers/opaque/Cargo.toml', 'src/node115-risk-ntl-value-readers/opaque/lib.rs', 'tests/test_risk_ntl_value_readers_115.py']", src)
if __name__ == "__main__":
    unittest.main()
