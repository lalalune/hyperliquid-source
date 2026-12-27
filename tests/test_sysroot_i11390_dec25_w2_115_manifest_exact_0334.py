"""Regression: test_sysroot_i11390_dec25_w2_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_sysroot_i11390_dec25_w2_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'cases.json', 'lock/Cargo.lock', 'lock/Cargo.toml', 'lock/sampler/Cargo.toml', 'lock/sampler/src/lib.rs', 'lock/src/lock.rs', 'lock/src/main.rs', 'lock/src/model.rs', 'lock/src/reads.rs', 'offline.log', 'records.json', 'slice/Cargo.lock', 'slice/Cargo.toml', 'slice/errors/Cargo.toml', 'slice/errors/src/lib.rs', 'slice/src/main.rs', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
