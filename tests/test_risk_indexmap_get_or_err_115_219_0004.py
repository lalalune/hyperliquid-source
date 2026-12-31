"""Regression: test_risk_indexmap_get_or_err_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_risk_indexmap_get_or_err_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['research/work-items/RE-007-node115-risk-indexmap-get-or-err/README.md', 'research/work-items/RE-007-node115-risk-indexmap-get-or-err/bodies.bin', 'research/work-items/RE-007-node115-risk-indexmap-get-or-err/callers.py', 'research/work-items/RE-007-node115-risk-indexmap-get-or-err/cfi.sh', 'research/work-items/RE-007-node115-risk-indexmap-get-or-err/location.py', 'research/work-items/RE-007-node115-risk-indexmap-get-or-err/offline.log', 'research/work-items/RE-007-node115-risk-indexmap-get-or-err/packet.json', 'research/work-items/RE-007-node115-risk-indexmap-get-or-err/records.json', 'research/work-items/RE-007-node115-risk-indexmap-get-or-err/register.py', 'research/work-items/RE-007-node115-risk-indexmap-get-or-err/verify.py', 'src/node115-risk-indexmap-get-or-err/Cargo.lock', 'src/node115-risk-indexmap-get-or-err/Cargo.toml', 'src/node115-risk-indexmap-get-or-err/README.md', 'src/node115-risk-indexmap-get-or-err/src/main.rs', 'src/node115-risk-indexmap-get-or-err/tests/target_vectors.rs', 'tests/test_risk_indexmap_get_or_err_115.py']", src)
if __name__ == "__main__":
    unittest.main()
