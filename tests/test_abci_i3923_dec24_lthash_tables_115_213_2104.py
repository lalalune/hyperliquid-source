"""Regression: test_abci_i3923_dec24_lthash_tables_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_abci_i3923_dec24_lthash_tables_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'lthash.rs', 'offline.log', 'records.json', 'tables.rs', 'vendor/arrayvec-0.7.8/Cargo.toml', 'vendor/arrayvec-0.7.8/LICENSE-APACHE', 'vendor/arrayvec-0.7.8/LICENSE-MIT', 'vendor/arrayvec-0.7.8/src/array_string.rs', 'vendor/arrayvec-0.7.8/src/arrayvec.rs', 'vendor/arrayvec-0.7.8/src/arrayvec_impl.rs', 'vendor/arrayvec-0.7.8/src/char.rs', 'vendor/arrayvec-0.7.8/src/errors.rs', 'vendor/arrayvec-0.7.8/src/lib.rs', 'vendor/arrayvec-0.7.8/src/utils.rs', 'vendor/blake3-1.7.0/Cargo.toml', 'vendor/blake3-1.7.0/LICENSE_A2', 'vendor/blake3-1.7.0/LICENSE_A2LLVM', 'vendor/blake3-1.7.0/LICENSE_CC0', 'vendor/blake3-1.7.0/src/ffi_avx2.rs', 'vendor/blake3-1.7.0/src/ffi_avx512.rs', 'vendor/blake3-1.7.0/src/ffi_neon.rs', 'vendor/blake3-1.7.0/src/ffi_sse2.rs', 'vendor/blake3-1.7.0/src/ffi_sse41.rs', 'vendor/blake3-1.7.0/src/guts.rs', 'vendor/blake3-1.7.0/src/io.rs', 'vendor/blake3-1.7.0/src/join.rs', 'vendor/blake3-1.7.0/src/lib.rs', 'vendor/blake3-1.7.0/src/platform.rs', 'vendor/blake3-1.7.0/src/portable.rs', 'vendor/blake3-1.7.0/src/rust_avx2.rs', 'vendor/blake3-1.7.0/src/rust_sse2.rs', 'vendor/blake3-1.7.0/src/rust_sse41.rs', 'vendor/blake3-1.7.0/src/test.rs', 'vendor/blake3-1.7.0/src/traits.rs', 'vendor/blake3-1.7.0/src/wasm32_simd.rs', 'vendor/constant_time_eq-0.3.1/Cargo.toml', 'vendor/constant_time_eq-0.3.1/LICENSE-APACHE', 'vendor/constant_time_eq-0.3.1/LICENSE-CC0', 'vendor/constant_time_eq-0.3.1/LICENSE-MIT0', 'vendor/constant_time_eq-0.3.1/src/lib.rs', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
