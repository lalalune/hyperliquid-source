"""Regression: test_rust_vendor_wave5_census_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_rust_vendor_wave5_census_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.json', 'census.py', 'licenses.json', 'w5_alloc_collections/Cargo.lock', 'w5_alloc_collections/Cargo.toml', 'w5_alloc_collections/src/main.rs', 'w5_cli_chrono_rayon_rdb/Cargo.lock', 'w5_cli_chrono_rayon_rdb/Cargo.toml', 'w5_cli_chrono_rayon_rdb/src/main.rs', 'w5_evm_alloy_revm41/Cargo.lock', 'w5_evm_alloy_revm41/Cargo.toml', 'w5_evm_alloy_revm41/src/main.rs', 'w5_http_h2_tokio_rpc/Cargo.lock', 'w5_http_h2_tokio_rpc/Cargo.toml', 'w5_http_h2_tokio_rpc/src/main.rs', 'w5_nested_collections_2/Cargo.lock', 'w5_nested_collections_2/Cargo.toml', 'w5_nested_collections_2/src/main.rs', 'w5_rlib_exact/Cargo.lock', 'w5_rlib_exact/Cargo.toml', 'w5_rlib_exact/src/lib.rs']", src)
if __name__ == "__main__":
    unittest.main()
