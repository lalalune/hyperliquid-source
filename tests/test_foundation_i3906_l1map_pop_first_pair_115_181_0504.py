"""Regression: test_foundation_i3906_l1map_pop_first_pair_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_foundation_i3906_l1map_pop_first_pair_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/base/Cargo.toml', 'probe/base/src/l1_map/entry.rs', 'probe/base/src/l1_map/mod.rs', 'probe/base/src/lib.rs', 'probe/hl/Cargo.toml', 'probe/hl/src/main.rs', 'probe/n32/Cargo.toml', 'probe/n32/src/lib.rs', 'probe/node/Cargo.toml', 'probe/node/src/lib.rs', 'probe/node/src/maps.rs', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
