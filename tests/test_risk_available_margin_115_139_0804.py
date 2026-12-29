"""Regression: test_risk_available_margin_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_risk_available_margin_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['research/work-items/RE-007-node115-risk-available-margin/README.md', 'research/work-items/RE-007-node115-risk-available-margin/bodies.bin', 'research/work-items/RE-007-node115-risk-available-margin/experiments.py', 'research/work-items/RE-007-node115-risk-available-margin/inputs/f6f6a1b634f886-am.rs.txt', 'research/work-items/RE-007-node115-risk-available-margin/offline.log', 'research/work-items/RE-007-node115-risk-available-margin/records.json', 'research/work-items/RE-007-node115-risk-available-margin/register.py', 'research/work-items/RE-007-node115-risk-available-margin/source-replay/README.md', 'research/work-items/RE-007-node115-risk-available-margin/source-replay/current.diff', 'research/work-items/RE-007-node115-risk-available-margin/source-replay/mode-change.diff', 'research/work-items/RE-007-node115-risk-available-margin/source-replay/mode-change.log', 'research/work-items/RE-007-node115-risk-available-margin/source-replay/offline.log', 'research/work-items/RE-007-node115-risk-available-margin/verify.py', 'src/node115-risk-available-margin/Cargo.toml', 'src/node115-risk-available-margin/src/lib.rs', 'tests/test_risk_available_margin_115.py']", src)
if __name__ == "__main__":
    unittest.main()
