"""Regression: test_risk_spot_keyed_refresh_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_risk_spot_keyed_refresh_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['research/work-items/RE-007-node115-risk-spot-keyed-refresh/README.md', 'research/work-items/RE-007-node115-risk-spot-keyed-refresh/bodies.bin', 'research/work-items/RE-007-node115-risk-spot-keyed-refresh/comparison.txt', 'research/work-items/RE-007-node115-risk-spot-keyed-refresh/packet.json', 'research/work-items/RE-007-node115-risk-spot-keyed-refresh/records.json', 'research/work-items/RE-007-node115-risk-spot-keyed-refresh/register.py', 'research/work-items/RE-007-node115-risk-spot-keyed-refresh/target-disassembly.txt', 'research/work-items/RE-007-node115-risk-spot-keyed-refresh/verify.py', 'src/node115-risk-spot-keyed-refresh/Cargo.lock', 'src/node115-risk-spot-keyed-refresh/Cargo.toml', 'src/node115-risk-spot-keyed-refresh/README.md', 'src/node115-risk-spot-keyed-refresh/main.rs', 'tests/test_risk_spot_keyed_refresh_115.py']", src)
if __name__ == "__main__":
    unittest.main()
