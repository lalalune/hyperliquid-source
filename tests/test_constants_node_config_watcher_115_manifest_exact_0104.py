"""Regression: test_constants_node_config_watcher_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_constants_node_config_watcher_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'callers.log', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/app/Cargo.toml', 'harness/app/src/loader.rs', 'harness/app/src/main.rs', 'harness/app/src/node_config.rs', 'harness/layout/Cargo.toml', 'harness/layout/src/main.rs', 'harness/libapp/Cargo.toml', 'harness/libapp/src/main.rs', 'harness/modtime/Cargo.toml', 'harness/modtime/src/lib.rs', 'harness/ncl/Cargo.toml', 'harness/ncl/src/lib.rs', 'harness/ncl/src/loader.rs', 'layout.txt', 'libcrate.py', 'offline.log', 'ours.bin', 'ours.json', 'records.json', 'variants.py', 'variants/always.rs', 'variants/asstr.rs', 'variants/closarg.rs', 'variants/closure.rs', 'variants/direct.rs', 'variants/flat.rs', 'variants/gen.rs', 'variants/gendirect.rs', 'variants/genref.rs', 'variants/helper.rs', 'variants/iflet.rs', 'variants/ivl.rs', 'variants/ivlflat.rs', 'variants/ivlflat2.rs', 'variants/ivlflat3.rs', 'variants/late.rs', 'variants/letblock.rs', 'variants/lettup.rs', 'variants/mtch.rs', 'variants/mtchw.rs', 'variants/mutw.rs', 'variants/refpath.rs', 'variants/tailcall.rs', 'variants/tup.rs', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
