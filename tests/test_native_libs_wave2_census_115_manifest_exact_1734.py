"""Regression: test_native_libs_wave2_census_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_native_libs_wave2_census_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]" if "self.assertEqual(sorted(line.split" in src else "assert sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'blake3-185/Cargo.lock', 'blake3-185/Cargo.toml', 'blake3-185/src/lib.rs', 'blst0317-portable/Cargo.lock', 'blst0317-portable/Cargo.toml', 'blst0317-portable/src/lib.rs', 'bodies.bin', 'census.json', 'census.py', 'jemalloc061-stats-prof/Cargo.lock', 'jemalloc061-stats-prof/Cargo.toml', 'jemalloc061-stats-prof/src/lib.rs', 'keccak-asm019/Cargo.lock', 'keccak-asm019/Cargo.toml', 'keccak-asm019/src/lib.rs', 'licenses.json', 'lz4-194/Cargo.lock', 'lz4-194/Cargo.toml', 'lz4-194/src/lib.rs', 'rocksdb0210/Cargo.lock', 'rocksdb0210/Cargo.toml', 'rocksdb0210/src/lib.rs', 'secp256k1sys0100-rec/Cargo.lock', 'secp256k1sys0100-rec/Cargo.toml', 'secp256k1sys0100-rec/src/lib.rs', 'secp256k1sys0110-rec/Cargo.lock', 'secp256k1sys0110-rec/Cargo.toml', 'secp256k1sys0110-rec/src/lib.rs', 'zstd2013-156/Cargo.lock', 'zstd2013-156/Cargo.toml', 'zstd2013-156/src/lib.rs']", src)
if __name__ == "__main__":
    unittest.main()
