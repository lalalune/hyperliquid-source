"""Regression: test_risk_question_template_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_risk_question_template_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['research/work-items/RE-007-node115-risk-question-template/README.md', 'research/work-items/RE-007-node115-risk-question-template/bodies.bin', 'research/work-items/RE-007-node115-risk-question-template/callers.py', 'research/work-items/RE-007-node115-risk-question-template/cfi.sh', 'research/work-items/RE-007-node115-risk-question-template/cfi_compare.py', 'research/work-items/RE-007-node115-risk-question-template/inputs/7a5f675a249e81-main.rs.txt', 'research/work-items/RE-007-node115-risk-question-template/negatives.py', 'research/work-items/RE-007-node115-risk-question-template/offline.log', 'research/work-items/RE-007-node115-risk-question-template/packet.json', 'research/work-items/RE-007-node115-risk-question-template/records.json', 'research/work-items/RE-007-node115-risk-question-template/register.py', 'research/work-items/RE-007-node115-risk-question-template/verify.py', 'src/node115-risk-question-template/Cargo.lock', 'src/node115-risk-question-template/Cargo.toml', 'src/node115-risk-question-template/README.md', 'tests/test_risk_question_template_115.py']", src)
if __name__ == "__main__":
    unittest.main()
