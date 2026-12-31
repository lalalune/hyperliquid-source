"""Regression: test_collections_monomorph_census_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_collections_monomorph_census_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.json', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bin_coll/Cargo.toml', 'harness/bin_coll/src/main.rs', 'harness/lib_coll/Cargo.toml', 'harness/lib_coll/src/btree.rs', 'harness/lib_coll/src/lib.rs', 'harness/lib_coll/src/sort.rs', 'harness/lib_coll/src/vd.rs', 'i3929-overlap-repair.md', 'i3929-reader-replay/README.md', 'i3929-reader-replay/after.log', 'i3929-reader-replay/before.log', 'i3929-reader-replay/build.log', 'i3929-reader-replay/linked.log', 'i3929-reader-replay/readers.log', 'i3929-reader-replay/stale-pin.log', 'i3929-reader-replay/target.log', 'licenses.json']", src)
if __name__ == "__main__":
    unittest.main()
