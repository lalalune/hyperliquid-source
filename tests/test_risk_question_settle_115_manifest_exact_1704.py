"""Regression: test_risk_question_settle_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_risk_question_settle_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]" if "self.assertEqual(sorted(line.split" in src else "assert sorted(line.split(None, 1)[1]", src)
        self.assertIn("['research/work-items/RE-007-node115-risk-question-settle/README.md', 'research/work-items/RE-007-node115-risk-question-settle/bodies.bin', 'research/work-items/RE-007-node115-risk-question-settle/callers.py', 'research/work-items/RE-007-node115-risk-question-settle/cfi.sh', 'research/work-items/RE-007-node115-risk-question-settle/cfi_compare.py', 'research/work-items/RE-007-node115-risk-question-settle/negatives.py', 'research/work-items/RE-007-node115-risk-question-settle/offline.log', 'research/work-items/RE-007-node115-risk-question-settle/packet.json', 'research/work-items/RE-007-node115-risk-question-settle/records.json', 'research/work-items/RE-007-node115-risk-question-settle/register.py', 'research/work-items/RE-007-node115-risk-question-settle/verify.py', 'src/node115-risk-question-settle/Cargo.lock', 'src/node115-risk-question-settle/Cargo.toml', 'src/node115-risk-question-settle/README.md', 'src/node115-risk-question-settle/src/main.rs', 'tests/test_risk_question_settle_115.py']", src)
if __name__ == "__main__":
    unittest.main()
