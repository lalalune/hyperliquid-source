"""Regression: test_risk_average_samples_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_risk_average_samples_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]" if "self.assertEqual(sorted(line.split" in src else "assert sorted(line.split(None, 1)[1]", src)
        self.assertIn("['research/work-items/RE-007-node115-risk-average-samples/README.md', 'research/work-items/RE-007-node115-risk-average-samples/bodies.bin', 'research/work-items/RE-007-node115-risk-average-samples/experiments.py', 'research/work-items/RE-007-node115-risk-average-samples/offline.log', 'research/work-items/RE-007-node115-risk-average-samples/packet.json', 'research/work-items/RE-007-node115-risk-average-samples/records.json', 'research/work-items/RE-007-node115-risk-average-samples/register.py', 'research/work-items/RE-007-node115-risk-average-samples/unwind.py', 'research/work-items/RE-007-node115-risk-average-samples/verify.py', 'src/node115-risk-average-samples/Cargo.lock', 'src/node115-risk-average-samples/Cargo.toml', 'src/node115-risk-average-samples/README.md', 'src/node115-risk-average-samples/bin/Cargo.toml', 'src/node115-risk-average-samples/bin/src/main.rs', 'src/node115-risk-average-samples/l1/Cargo.toml', 'src/node115-risk-average-samples/l1/src/lib.rs', 'tests/test_risk_average_samples_115.py']", src)
if __name__ == "__main__":
    unittest.main()
