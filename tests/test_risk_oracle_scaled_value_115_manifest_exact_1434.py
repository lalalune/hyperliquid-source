"""Regression: test_risk_oracle_scaled_value_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_risk_oracle_scaled_value_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]" if "self.assertEqual(sorted(line.split" in src else "assert sorted(line.split(None, 1)[1]", src)
        self.assertIn("['research/work-items/RE-007-node115-risk-oracle-scaled-value/README.md', 'research/work-items/RE-007-node115-risk-oracle-scaled-value/bodies.bin', 'research/work-items/RE-007-node115-risk-oracle-scaled-value/comparison.txt', 'research/work-items/RE-007-node115-risk-oracle-scaled-value/packet.json', 'research/work-items/RE-007-node115-risk-oracle-scaled-value/records.json', 'research/work-items/RE-007-node115-risk-oracle-scaled-value/register.py', 'research/work-items/RE-007-node115-risk-oracle-scaled-value/target-disassembly.txt', 'research/work-items/RE-007-node115-risk-oracle-scaled-value/verify.py', 'src/node115-risk-oracle-scaled-value/Cargo.lock', 'src/node115-risk-oracle-scaled-value/Cargo.toml', 'src/node115-risk-oracle-scaled-value/README.md', 'src/node115-risk-oracle-scaled-value/main.rs', 'src/node115-risk-oracle-scaled-value/opaque/Cargo.toml', 'src/node115-risk-oracle-scaled-value/opaque/lib.rs', 'tests/test_risk_oracle_scaled_value_115.py']", src)
if __name__ == "__main__":
    unittest.main()
