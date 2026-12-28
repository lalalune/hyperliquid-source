"""Regression: test_risk_asset_ntl_fold_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_risk_asset_ntl_fold_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['research/work-items/RE-007-node115-risk-asset-ntl-fold/README.md', 'research/work-items/RE-007-node115-risk-asset-ntl-fold/bodies.bin', 'research/work-items/RE-007-node115-risk-asset-ntl-fold/offline.log', 'research/work-items/RE-007-node115-risk-asset-ntl-fold/packet.json', 'research/work-items/RE-007-node115-risk-asset-ntl-fold/records.json', 'research/work-items/RE-007-node115-risk-asset-ntl-fold/register.py', 'research/work-items/RE-007-node115-risk-asset-ntl-fold/shape.py', 'research/work-items/RE-007-node115-risk-asset-ntl-fold/verify.py', 'src/node115-risk-asset-ntl-fold/Cargo.lock', 'src/node115-risk-asset-ntl-fold/Cargo.toml', 'src/node115-risk-asset-ntl-fold/bin/Cargo.toml', 'src/node115-risk-asset-ntl-fold/bin/src/main.rs', 'src/node115-risk-asset-ntl-fold/fold/Cargo.toml', 'src/node115-risk-asset-ntl-fold/fold/src/lib.rs', 'src/node115-risk-asset-ntl-fold/l1map/Cargo.toml', 'src/node115-risk-asset-ntl-fold/l1map/src/lib.rs', 'tests/test_risk_asset_ntl_fold_115.py']", src)
if __name__ == "__main__":
    unittest.main()
