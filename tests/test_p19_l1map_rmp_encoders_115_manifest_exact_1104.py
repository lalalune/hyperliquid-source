"""Regression: test_p19_l1map_rmp_encoders_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_p19_l1map_rmp_encoders_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/app/Cargo.toml', 'harness/app/src/main.rs', 'harness/e0/Cargo.toml', 'harness/e0/src/lib.rs', 'harness/e1/Cargo.toml', 'harness/e1/src/lib.rs', 'harness/e2/Cargo.toml', 'harness/e2/src/lib.rs', 'harness/e3/Cargo.toml', 'harness/e3/src/lib.rs', 'harness/e4/Cargo.toml', 'harness/e4/src/lib.rs', 'harness/e5/Cargo.toml', 'harness/e5/src/lib.rs', 'harness/e6/Cargo.toml', 'harness/e6/src/lib.rs', 'harness/e7/Cargo.toml', 'harness/e7/src/lib.rs', 'harness/e8/Cargo.toml', 'harness/e8/src/lib.rs', 'harness/e9/Cargo.toml', 'harness/e9/src/lib.rs', 'harness/f0/Cargo.toml', 'harness/f0/src/lib.rs', 'harness/f1/Cargo.toml', 'harness/f1/src/lib.rs', 'harness/f2/Cargo.toml', 'harness/f2/src/lib.rs', 'harness/f3/Cargo.toml', 'harness/f3/src/lib.rs', 'harness/f4/Cargo.toml', 'harness/f4/src/lib.rs', 'harness/g0/Cargo.toml', 'harness/g0/src/lib.rs', 'harness/g1/Cargo.toml', 'harness/g1/src/lib.rs', 'harness/g2/Cargo.toml', 'harness/g2/src/lib.rs', 'harness/g3/Cargo.toml', 'harness/g3/src/lib.rs', 'harness/g4/Cargo.toml', 'harness/g4/src/lib.rs', 'harness/g5/Cargo.toml', 'harness/g5/src/lib.rs', 'harness/g7/Cargo.toml', 'harness/g7/src/lib.rs', 'harness/g8/Cargo.toml', 'harness/g8/src/lib.rs', 'harness/g9/Cargo.toml', 'harness/g9/src/lib.rs', 'harness/lib/Cargo.toml', 'harness/lib/src/lib.rs', 'objects.py', 'offline.log', 'records.json', 'target.py']", src)

if __name__ == "__main__":
    unittest.main()
