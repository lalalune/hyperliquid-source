"""Regression: test_wave20_rmp_serde_b_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_wave20_rmp_serde_b_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'bucket_fdes.json', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bin_rmpb/Cargo.toml', 'harness/bin_rmpb/src/main.rs', 'harness/fam_wm/Cargo.toml', 'harness/fam_wm/src/lib.rs', 'harness/fam_wm2/Cargo.toml', 'harness/fam_wm2/src/lib.rs', 'harness/lib_rmpb/Cargo.toml', 'harness/lib_rmpb/src/lib.rs', 'harness_c/Cargo.lock', 'harness_c/Cargo.toml', 'harness_c/bin_w20c/Cargo.toml', 'harness_c/bin_w20c/src/main.rs', 'harness_c/fam_dq/Cargo.toml', 'harness_c/fam_dq/src/lib.rs', 'harness_c/fam_dqt0/Cargo.toml', 'harness_c/fam_dqt0/src/lib.rs', 'harness_c/fam_dqt1/Cargo.toml', 'harness_c/fam_dqt1/src/lib.rs', 'harness_c/fam_dqt2/Cargo.toml', 'harness_c/fam_dqt2/src/lib.rs', 'harness_c/fam_dqt3/Cargo.toml', 'harness_c/fam_dqt3/src/lib.rs', 'harness_c/fam_dqt4/Cargo.toml', 'harness_c/fam_dqt4/src/lib.rs', 'harness_c/fam_dqt5/Cargo.toml', 'harness_c/fam_dqt5/src/lib.rs', 'harness_c/fam_dqt6/Cargo.toml', 'harness_c/fam_dqt6/src/lib.rs', 'harness_c/fam_dqt7/Cargo.toml', 'harness_c/fam_dqt7/src/lib.rs', 'harness_c/fam_fl/Cargo.toml', 'harness_c/fam_fl/src/lib.rs', 'harness_c/fam_nv/Cargo.toml', 'harness_c/fam_nv/src/lib.rs', 'harness_c/fam_vs/Cargo.toml', 'harness_c/fam_vs/src/lib.rs', 'harness_c/lib_w20c/Cargo.toml', 'harness_c/lib_w20c/src/lib.rs', 'licenses.json', 'windows.json']", src)
if __name__ == "__main__":
    unittest.main()
