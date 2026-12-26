"""Regression: test_risk_mark_clear_115 must not false-pass on a dropped/duplicated manifest entry."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_risk_mark_clear_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(", src)
        self.assertIn("{'research/work-items/RE-007-node115-risk-mark-clear/README.md', 'research/work-items/RE-007-node115-risk-mark-clear/offline.log', 'research/work-items/RE-007-node115-risk-mark-clear/bodies.bin', 'research/work-items/RE-007-node115-risk-mark-clear/packet.json', 'research/work-items/RE-007-node115-risk-mark-clear/records.json', 'research/work-items/RE-007-node115-risk-mark-clear/register.py', 'research/work-items/RE-007-node115-risk-mark-clear/target.objdump.txt', 'research/work-items/RE-007-node115-risk-mark-clear/variants.tsv', 'research/work-items/RE-007-node115-risk-mark-clear/verify.py'}", src)
        self.assertNotEqual({"a.py", "a.py"}, {"a.py", "verify.py"})

if __name__ == "__main__":
    unittest.main()
