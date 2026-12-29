"""Regression: test_risk_ntl_share_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_risk_ntl_share_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['research/work-items/RE-007-node115-risk-ntl-share/README.md', 'research/work-items/RE-007-node115-risk-ntl-share/bodies.bin', 'research/work-items/RE-007-node115-risk-ntl-share/inputs/3997d3f22f879f-lib.rs.txt', 'research/work-items/RE-007-node115-risk-ntl-share/offline.log', 'research/work-items/RE-007-node115-risk-ntl-share/packet.json', 'research/work-items/RE-007-node115-risk-ntl-share/records.json', 'research/work-items/RE-007-node115-risk-ntl-share/register.py', 'research/work-items/RE-007-node115-risk-ntl-share/verify.py', 'src/node115-risk-ntl-share/Cargo.lock', 'src/node115-risk-ntl-share/Cargo.toml', 'src/node115-risk-ntl-share/bin/Cargo.toml', 'src/node115-risk-ntl-share/bin/src/main.rs', 'src/node115-risk-ntl-share/l1/Cargo.toml', 'src/node115-risk-ntl-share/qtys/Cargo.toml', 'src/node115-risk-ntl-share/qtys/src/lib.rs', 'tests/test_risk_ntl_share_115.py']", src)
if __name__ == "__main__":
    unittest.main()
