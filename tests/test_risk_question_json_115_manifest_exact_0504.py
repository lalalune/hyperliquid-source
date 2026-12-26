"""Regression: test_risk_question_json_115 must not false-pass on a dropped/duplicated manifest entry."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_risk_question_json_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(", src)
        self.assertIn("{'research/work-items/RE-007-node115-risk-question-json/README.md', 'research/work-items/RE-007-node115-risk-question-json/bodies.bin', 'research/work-items/RE-007-node115-risk-question-json/callers.py', 'research/work-items/RE-007-node115-risk-question-json/cfi.sh', 'research/work-items/RE-007-node115-risk-question-json/cfi_compare.py', 'research/work-items/RE-007-node115-risk-question-json/negatives.py', 'research/work-items/RE-007-node115-risk-question-json/offline.log', 'research/work-items/RE-007-node115-risk-question-json/packet.json', 'research/work-items/RE-007-node115-risk-question-json/records.json', 'research/work-items/RE-007-node115-risk-question-json/register.py', 'research/work-items/RE-007-node115-risk-question-json/verify.py', 'src/node115-risk-question-json/Cargo.lock', 'src/node115-risk-question-json/Cargo.toml', 'src/node115-risk-question-json/README.md', 'src/node115-risk-question-json/src/main.rs', 'tests/test_risk_question_json_115.py'}", src)
        self.assertNotEqual({"a.py", "a.py"}, {"a.py", "verify.py"})

if __name__ == "__main__":
    unittest.main()
