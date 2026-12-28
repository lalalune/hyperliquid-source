"""Regression: test_rust_vendor_wave7_census_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_rust_vendor_wave7_census_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.json', 'census.py', 'licenses.json', 'w7_evm_alloy_revm_crypto/Cargo.lock', 'w7_evm_alloy_revm_crypto/Cargo.toml', 'w7_evm_alloy_revm_crypto/src/main.rs', 'w7_serde_json_rmp_exact/Cargo.lock', 'w7_serde_json_rmp_exact/Cargo.toml', 'w7_serde_json_rmp_exact/src/main.rs', 'w7_stdlib_sort_btree_deque/Cargo.lock', 'w7_stdlib_sort_btree_deque/Cargo.toml', 'w7_stdlib_sort_btree_deque/src/main.rs', 'w7_tokio_tower_openssl_net/Cargo.lock', 'w7_tokio_tower_openssl_net/Cargo.toml', 'w7_tokio_tower_openssl_net/src/main.rs', 'w7e_btree_sort_grid2/Cargo.lock', 'w7e_btree_sort_grid2/Cargo.toml', 'w7e_btree_sort_grid2/src/main.rs', 'w7f_std_once_tls_hash_vec/Cargo.lock', 'w7f_std_once_tls_hash_vec/Cargo.toml', 'w7f_std_once_tls_hash_vec/src/main.rs']", src)
if __name__ == "__main__":
    unittest.main()
