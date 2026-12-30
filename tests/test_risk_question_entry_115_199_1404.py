"""Regression: test_risk_question_entry_115.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_risk_question_entry_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['research/work-items/RE-007-node115-risk-question-entry/README.md', 'research/work-items/RE-007-node115-risk-question-entry/bodies.bin', 'research/work-items/RE-007-node115-risk-question-entry/callers.py', 'research/work-items/RE-007-node115-risk-question-entry/cfi.sh', 'research/work-items/RE-007-node115-risk-question-entry/cfi_compare.py', 'research/work-items/RE-007-node115-risk-question-entry/negatives.py', 'research/work-items/RE-007-node115-risk-question-entry/offline.log', 'research/work-items/RE-007-node115-risk-question-entry/packet.json', 'research/work-items/RE-007-node115-risk-question-entry/records.json', 'research/work-items/RE-007-node115-risk-question-entry/register.py', 'research/work-items/RE-007-node115-risk-question-entry/verify.py', 'src/node115-risk-question-entry/Cargo.lock', 'src/node115-risk-question-entry/Cargo.toml', 'src/node115-risk-question-entry/README.md', 'src/node115-risk-question-entry/src/main.rs', 'tests/test_risk_question_entry_115.py']", src)
if __name__ == "__main__":
    unittest.main()
