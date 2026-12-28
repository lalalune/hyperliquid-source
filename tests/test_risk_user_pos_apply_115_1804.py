"""Regression: test_risk_user_pos_apply_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_risk_user_pos_apply_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['research/work-items/RE-007-node115-risk-user-pos-apply/README.md', 'research/work-items/RE-007-node115-risk-user-pos-apply/bodies.bin', 'research/work-items/RE-007-node115-risk-user-pos-apply/calls.py', 'research/work-items/RE-007-node115-risk-user-pos-apply/offline.log', 'research/work-items/RE-007-node115-risk-user-pos-apply/packet.json', 'research/work-items/RE-007-node115-risk-user-pos-apply/records.json', 'research/work-items/RE-007-node115-risk-user-pos-apply/register.py', 'research/work-items/RE-007-node115-risk-user-pos-apply/shape.py', 'research/work-items/RE-007-node115-risk-user-pos-apply/verify.py', 'src/node115-risk-user-pos-apply/Cargo.lock', 'src/node115-risk-user-pos-apply/Cargo.toml', 'src/node115-risk-user-pos-apply/src/main.rs', 'tests/test_risk_user_pos_apply_115.py']", src)
if __name__ == "__main__":
    unittest.main()
