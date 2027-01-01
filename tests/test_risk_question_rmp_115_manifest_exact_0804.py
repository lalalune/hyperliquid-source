"""Regression: test_risk_question_rmp_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_risk_question_rmp_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['research/work-items/RE-007-node115-risk-question-rmp/README.md', 'research/work-items/RE-007-node115-risk-question-rmp/bodies.bin', 'research/work-items/RE-007-node115-risk-question-rmp/callers.py', 'research/work-items/RE-007-node115-risk-question-rmp/cfi.sh', 'research/work-items/RE-007-node115-risk-question-rmp/cfi_compare.py', 'research/work-items/RE-007-node115-risk-question-rmp/negatives.py', 'research/work-items/RE-007-node115-risk-question-rmp/offline.log', 'research/work-items/RE-007-node115-risk-question-rmp/packet.json', 'research/work-items/RE-007-node115-risk-question-rmp/records.json', 'research/work-items/RE-007-node115-risk-question-rmp/register.py', 'research/work-items/RE-007-node115-risk-question-rmp/verify.py', 'src/node115-risk-question-rmp/Cargo.lock', 'src/node115-risk-question-rmp/Cargo.toml', 'src/node115-risk-question-rmp/README.md', 'src/node115-risk-question-rmp/src/main.rs', 'tests/test_risk_question_rmp_115.py']", src)
if __name__ == "__main__":
    unittest.main()
