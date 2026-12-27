"""Regression: test_risk_question_add_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_risk_question_add_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['research/work-items/RE-007-node115-risk-question-add/README.md', 'research/work-items/RE-007-node115-risk-question-add/bodies.bin', 'research/work-items/RE-007-node115-risk-question-add/callers.py', 'research/work-items/RE-007-node115-risk-question-add/cfi.sh', 'research/work-items/RE-007-node115-risk-question-add/cfi_compare.py', 'research/work-items/RE-007-node115-risk-question-add/negatives.py', 'research/work-items/RE-007-node115-risk-question-add/offline.log', 'research/work-items/RE-007-node115-risk-question-add/packet.json', 'research/work-items/RE-007-node115-risk-question-add/records.json', 'research/work-items/RE-007-node115-risk-question-add/register.py', 'research/work-items/RE-007-node115-risk-question-add/verify.py', 'src/node115-risk-question-add/Cargo.lock', 'src/node115-risk-question-add/Cargo.toml', 'src/node115-risk-question-add/README.md', 'src/node115-risk-question-add/src/main.rs', 'tests/test_risk_question_add_115.py']", src)

if __name__ == "__main__":
    unittest.main()
