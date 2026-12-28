"""Regression: test_pdi_lookup_guard_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_pdi_lookup_guard_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['research/work-items/RE-007-i3920-pdi-lookup-guard-partial/README.md', 'research/work-items/RE-007-i3920-pdi-lookup-guard-partial/bodies.bin', 'research/work-items/RE-007-i3920-pdi-lookup-guard-partial/build.py', 'research/work-items/RE-007-i3920-pdi-lookup-guard-partial/census.json', 'research/work-items/RE-007-i3920-pdi-lookup-guard-partial/harness/Cargo.lock', 'research/work-items/RE-007-i3920-pdi-lookup-guard-partial/harness/Cargo.toml', 'research/work-items/RE-007-i3920-pdi-lookup-guard-partial/harness/b/Cargo.toml', 'research/work-items/RE-007-i3920-pdi-lookup-guard-partial/harness/b/src/main.rs', 'research/work-items/RE-007-i3920-pdi-lookup-guard-partial/harness/base/Cargo.toml', 'research/work-items/RE-007-i3920-pdi-lookup-guard-partial/harness/base/src/lib.rs', 'research/work-items/RE-007-i3920-pdi-lookup-guard-partial/harness/dex/Cargo.toml', 'research/work-items/RE-007-i3920-pdi-lookup-guard-partial/harness/dex/src/lib.rs', 'research/work-items/RE-007-i3920-pdi-lookup-guard-partial/harness/ex/Cargo.toml', 'research/work-items/RE-007-i3920-pdi-lookup-guard-partial/harness/ex/src/lib.rs', 'research/work-items/RE-007-i3920-pdi-lookup-guard-partial/harness/rust-toolchain.toml', 'research/work-items/RE-007-i3920-pdi-lookup-guard-partial/negative.sh', 'research/work-items/RE-007-i3920-pdi-lookup-guard-partial/offline.log', 'research/work-items/RE-007-i3920-pdi-lookup-guard-partial/plan.json', 'tests/test_pdi_lookup_guard_115.py']", src)
if __name__ == "__main__":
    unittest.main()
