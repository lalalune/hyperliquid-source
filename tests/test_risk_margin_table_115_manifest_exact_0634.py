"""Regression: test_risk_margin_table_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_risk_margin_table_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'research/work-items/RE-007-node115-risk-margin-table/attribution.py', 'research/work-items/RE-007-node115-risk-margin-table/bodies.bin', 'research/work-items/RE-007-node115-risk-margin-table/comparison.txt', 'research/work-items/RE-007-node115-risk-margin-table/offline.log', 'research/work-items/RE-007-node115-risk-margin-table/packet.json', 'research/work-items/RE-007-node115-risk-margin-table/README.md', 'research/work-items/RE-007-node115-risk-margin-table/records.json', 'research/work-items/RE-007-node115-risk-margin-table/register.py', 'research/work-items/RE-007-node115-risk-margin-table/target-disassembly.txt', 'research/work-items/RE-007-node115-risk-margin-table/verify.py', 'src/node115-risk-margin-table/Cargo.lock', 'src/node115-risk-margin-table/Cargo.toml', 'src/node115-risk-margin-table/main.rs', 'src/node115-risk-margin-table/README.md', 'tests/test_risk_margin_table_115.py'}", src)

if __name__ == "__main__":
    unittest.main()
