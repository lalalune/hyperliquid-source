"""Regression: test_wave20_sysroot_mono_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_wave20_sysroot_mono_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bin_sm/Cargo.toml', 'harness/bin_sm/src/main.rs', 'harness/bt_ord_types.json', 'harness/bt_types.json', 'harness/build.sh', 'harness/gen_harness.py', 'harness/lib_sm/Cargo.toml', 'harness/lib_sm/src/btl.rs', 'harness/lib_sm/src/ctx.rs', 'harness/lib_sm/src/gen_bt.rs', 'harness/lib_sm/src/gen_ctx.rs', 'harness/lib_sm/src/gen_vd.rs', 'harness/lib_sm/src/lib.rs', 'harness/lib_sm/src/vdq.rs', 'harness/vd_types.json', 'licenses.json', 'windows.json']", src)
if __name__ == "__main__":
    unittest.main()
