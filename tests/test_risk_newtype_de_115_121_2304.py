"""Regression: test_risk_newtype_de_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_risk_newtype_de_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['research/work-items/RE-007-node115-risk-newtype-de/README.md', 'research/work-items/RE-007-node115-risk-newtype-de/bodies.bin', 'research/work-items/RE-007-node115-risk-newtype-de/callers.py', 'research/work-items/RE-007-node115-risk-newtype-de/cfi.sh', 'research/work-items/RE-007-node115-risk-newtype-de/cfi_compare.py', 'research/work-items/RE-007-node115-risk-newtype-de/negatives.py', 'research/work-items/RE-007-node115-risk-newtype-de/offline.log', 'research/work-items/RE-007-node115-risk-newtype-de/packet.json', 'research/work-items/RE-007-node115-risk-newtype-de/records.json', 'research/work-items/RE-007-node115-risk-newtype-de/register.py', 'research/work-items/RE-007-node115-risk-newtype-de/verify.py', 'src/node115-risk-newtype-de/Cargo.lock', 'src/node115-risk-newtype-de/Cargo.toml', 'src/node115-risk-newtype-de/README.md', 'src/node115-risk-newtype-de/src/main.rs', 'tests/test_risk_newtype_de_115.py']", src)
if __name__ == "__main__":
    unittest.main()
