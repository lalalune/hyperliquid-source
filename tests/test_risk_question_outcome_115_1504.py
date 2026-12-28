"""Regression: test_risk_question_outcome_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_risk_question_outcome_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['research/work-items/RE-007-node115-risk-question-outcome/README.md', 'research/work-items/RE-007-node115-risk-question-outcome/bodies.bin', 'research/work-items/RE-007-node115-risk-question-outcome/callers.py', 'research/work-items/RE-007-node115-risk-question-outcome/cfi.sh', 'research/work-items/RE-007-node115-risk-question-outcome/cfi_compare.py', 'research/work-items/RE-007-node115-risk-question-outcome/offline.log', 'research/work-items/RE-007-node115-risk-question-outcome/packet.json', 'research/work-items/RE-007-node115-risk-question-outcome/records.json', 'research/work-items/RE-007-node115-risk-question-outcome/register.py', 'research/work-items/RE-007-node115-risk-question-outcome/verify.py', 'src/node115-risk-question-outcome/Cargo.lock', 'src/node115-risk-question-outcome/Cargo.toml', 'src/node115-risk-question-outcome/README.md', 'src/node115-risk-question-outcome/src/main.rs', 'src/node115-risk-question-outcome/tests/target_vectors.rs', 'tests/test_risk_question_outcome_115.py']", src)
if __name__ == "__main__":
    unittest.main()
