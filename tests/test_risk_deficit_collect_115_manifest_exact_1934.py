"""Regression: test_risk_deficit_collect_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_risk_deficit_collect_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['research/work-items/RE-007-node115-risk-deficit-collect/README.md', 'research/work-items/RE-007-node115-risk-deficit-collect/bodies.bin', 'research/work-items/RE-007-node115-risk-deficit-collect/callers.py', 'research/work-items/RE-007-node115-risk-deficit-collect/offline.log', 'research/work-items/RE-007-node115-risk-deficit-collect/packet.json', 'research/work-items/RE-007-node115-risk-deficit-collect/records.json', 'research/work-items/RE-007-node115-risk-deficit-collect/register.py', 'research/work-items/RE-007-node115-risk-deficit-collect/verify.py', 'src/node115-risk-deficit-collect/Cargo.lock', 'src/node115-risk-deficit-collect/Cargo.toml', 'src/node115-risk-deficit-collect/README.md', 'src/node115-risk-deficit-collect/main.rs', 'tests/test_risk_deficit_collect_115.py']", src)
if __name__ == "__main__":
    unittest.main()
