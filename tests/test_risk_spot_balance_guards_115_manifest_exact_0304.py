"""Regression: test_risk_spot_balance_guards_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_risk_spot_balance_guards_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['research/work-items/RE-007-node115-risk-spot-balance-guards/README.md', 'research/work-items/RE-007-node115-risk-spot-balance-guards/bodies.bin', 'research/work-items/RE-007-node115-risk-spot-balance-guards/comparison.txt', 'research/work-items/RE-007-node115-risk-spot-balance-guards/packet.json', 'research/work-items/RE-007-node115-risk-spot-balance-guards/records.json', 'research/work-items/RE-007-node115-risk-spot-balance-guards/register.py', 'research/work-items/RE-007-node115-risk-spot-balance-guards/target-disassembly.txt', 'research/work-items/RE-007-node115-risk-spot-balance-guards/verify.py', 'src/node115-risk-spot-balance-guards/Cargo.lock', 'src/node115-risk-spot-balance-guards/Cargo.toml', 'src/node115-risk-spot-balance-guards/README.md', 'src/node115-risk-spot-balance-guards/main.rs', 'src/node115-risk-spot-balance-guards/opaque/Cargo.toml', 'src/node115-risk-spot-balance-guards/opaque/lib.rs', 'tests/test_risk_spot_balance_guards_115.py']", src)
if __name__ == "__main__":
    unittest.main()
