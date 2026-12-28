"""Regression: test_risk_spot_try_hold_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_risk_spot_try_hold_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['research/work-items/RE-007-node115-risk-spot-try-hold/README.md', 'research/work-items/RE-007-node115-risk-spot-try-hold/bodies.bin', 'research/work-items/RE-007-node115-risk-spot-try-hold/callers.py', 'research/work-items/RE-007-node115-risk-spot-try-hold/cfi.sh', 'research/work-items/RE-007-node115-risk-spot-try-hold/compare.py', 'research/work-items/RE-007-node115-risk-spot-try-hold/offline.log', 'research/work-items/RE-007-node115-risk-spot-try-hold/packet.json', 'research/work-items/RE-007-node115-risk-spot-try-hold/records.json', 'research/work-items/RE-007-node115-risk-spot-try-hold/register.py', 'research/work-items/RE-007-node115-risk-spot-try-hold/scan.sh', 'research/work-items/RE-007-node115-risk-spot-try-hold/variants.py', 'research/work-items/RE-007-node115-risk-spot-try-hold/verify.py', 'src/node115-risk-spot-try-hold/Cargo.lock', 'src/node115-risk-spot-try-hold/Cargo.toml', 'src/node115-risk-spot-try-hold/README.md', 'src/node115-risk-spot-try-hold/ext/Cargo.toml', 'src/node115-risk-spot-try-hold/ext/src/lib.rs', 'src/node115-risk-spot-try-hold/src/main.rs', 'src/node115-risk-spot-try-hold/tests/target_vectors.rs', 'tests/test_risk_spot_try_hold_115.py']", src)
if __name__ == "__main__":
    unittest.main()
