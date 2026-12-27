"""Regression: test_pdi_refresh_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_pdi_refresh_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['research/work-items/RE-007-i3920-pdi-refresh/README.md', 'research/work-items/RE-007-i3920-pdi-refresh/bodies.bin', 'research/work-items/RE-007-i3920-pdi-refresh/build.py', 'research/work-items/RE-007-i3920-pdi-refresh/census.json', 'research/work-items/RE-007-i3920-pdi-refresh/harness/Cargo.lock', 'research/work-items/RE-007-i3920-pdi-refresh/harness/Cargo.toml', 'research/work-items/RE-007-i3920-pdi-refresh/harness/b/Cargo.toml', 'research/work-items/RE-007-i3920-pdi-refresh/harness/b/src/main.rs', 'research/work-items/RE-007-i3920-pdi-refresh/harness/base/Cargo.toml', 'research/work-items/RE-007-i3920-pdi-refresh/harness/base/src/err.rs', 'research/work-items/RE-007-i3920-pdi-refresh/harness/base/src/lib.rs', 'research/work-items/RE-007-i3920-pdi-refresh/harness/dex/Cargo.toml', 'research/work-items/RE-007-i3920-pdi-refresh/harness/dex/src/lib.rs', 'research/work-items/RE-007-i3920-pdi-refresh/harness/ex/Cargo.toml', 'research/work-items/RE-007-i3920-pdi-refresh/harness/ex/src/lib.rs', 'research/work-items/RE-007-i3920-pdi-refresh/harness/rust-toolchain.toml', 'research/work-items/RE-007-i3920-pdi-refresh/negative.sh', 'research/work-items/RE-007-i3920-pdi-refresh/offline.log', 'research/work-items/RE-007-i3920-pdi-refresh/plan.json', 'tests/test_pdi_refresh_115.py']", src)
if __name__ == "__main__":
    unittest.main()
