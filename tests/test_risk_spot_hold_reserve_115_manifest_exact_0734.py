"""Regression: test_risk_spot_hold_reserve_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_risk_spot_hold_reserve_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'research/work-items/RE-007-node115-risk-spot-hold-reserve/bodies.bin', 'research/work-items/RE-007-node115-risk-spot-hold-reserve/comparison.txt', 'research/work-items/RE-007-node115-risk-spot-hold-reserve/packet.json', 'research/work-items/RE-007-node115-risk-spot-hold-reserve/README.md', 'research/work-items/RE-007-node115-risk-spot-hold-reserve/records.json', 'research/work-items/RE-007-node115-risk-spot-hold-reserve/register.py', 'research/work-items/RE-007-node115-risk-spot-hold-reserve/target-disassembly.txt', 'research/work-items/RE-007-node115-risk-spot-hold-reserve/verify.py', 'src/node115-risk-spot-hold-reserve/Cargo.lock', 'src/node115-risk-spot-hold-reserve/Cargo.toml', 'src/node115-risk-spot-hold-reserve/main.rs', 'src/node115-risk-spot-hold-reserve/README.md', 'tests/test_risk_spot_hold_reserve_115.py'}", src)

if __name__ == "__main__":
    unittest.main()
