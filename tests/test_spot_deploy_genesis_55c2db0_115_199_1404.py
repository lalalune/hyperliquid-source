"""Regression: test_spot_deploy_genesis_55c2db0_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_spot_deploy_genesis_55c2db0_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/books/src/books.rs', 'harness/deps/lib.rs', 'harness/jemalloc.rs', 'harness/l1/src/err.rs', 'harness/l1/src/genesis.rs', 'harness/l1/src/lib.rs', 'harness/l1/src/rows.rs', 'harness/l1/src/small_map.rs', 'harness/l1/src/spot_meta.rs', 'harness/l1/src/state.rs', 'harness/top.rs', 'offline.log', 'rebuild_match.py', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
