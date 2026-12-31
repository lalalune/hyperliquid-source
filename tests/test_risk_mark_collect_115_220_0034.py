"""Regression: test_risk_mark_collect_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_risk_mark_collect_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['research/work-items/RE-007-node115-risk-mark-collect/README.md', 'research/work-items/RE-007-node115-risk-mark-collect/bodies.bin', 'research/work-items/RE-007-node115-risk-mark-collect/boundary.py', 'research/work-items/RE-007-node115-risk-mark-collect/calls.py', 'research/work-items/RE-007-node115-risk-mark-collect/offline.log', 'research/work-items/RE-007-node115-risk-mark-collect/packet.json', 'research/work-items/RE-007-node115-risk-mark-collect/records.json', 'research/work-items/RE-007-node115-risk-mark-collect/register.py', 'research/work-items/RE-007-node115-risk-mark-collect/shape.py', 'research/work-items/RE-007-node115-risk-mark-collect/verify.py', 'src/node115-risk-mark-collect/Cargo.lock', 'src/node115-risk-mark-collect/Cargo.toml', 'src/node115-risk-mark-collect/px/Cargo.toml', 'src/node115-risk-mark-collect/px/src/lib.rs', 'src/node115-risk-mark-collect/src/main.rs', 'tests/test_risk_mark_collect_115.py']", src)
if __name__ == "__main__":
    unittest.main()
