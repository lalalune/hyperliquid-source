"""Regression: test_risk_indexmap_lookups_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_risk_indexmap_lookups_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['research/work-items/RE-007-node115-risk-indexmap-lookups/README.md', 'research/work-items/RE-007-node115-risk-indexmap-lookups/bodies.bin', 'research/work-items/RE-007-node115-risk-indexmap-lookups/callers.py', 'research/work-items/RE-007-node115-risk-indexmap-lookups/cfi.sh', 'research/work-items/RE-007-node115-risk-indexmap-lookups/location.py', 'research/work-items/RE-007-node115-risk-indexmap-lookups/offline.log', 'research/work-items/RE-007-node115-risk-indexmap-lookups/packet.json', 'research/work-items/RE-007-node115-risk-indexmap-lookups/records.json', 'research/work-items/RE-007-node115-risk-indexmap-lookups/register.py', 'research/work-items/RE-007-node115-risk-indexmap-lookups/scan.sh', 'research/work-items/RE-007-node115-risk-indexmap-lookups/variants.py', 'research/work-items/RE-007-node115-risk-indexmap-lookups/verify.py', 'src/node115-risk-indexmap-lookups/Cargo.lock', 'src/node115-risk-indexmap-lookups/Cargo.toml', 'src/node115-risk-indexmap-lookups/README.md', 'src/node115-risk-indexmap-lookups/src/main.rs', 'src/node115-risk-indexmap-lookups/tests/target_vectors.rs', 'tests/test_risk_indexmap_lookups_115.py']", src)
if __name__ == "__main__":
    unittest.main()
