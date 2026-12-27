"""Regression: test_rust_tls_runtime_census_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_rust_tls_runtime_census_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.json', 'census.py', 'licenses.json', 'peer-overlap-replay.md', 'rt_cli_regex_par_crypto/Cargo.lock', 'rt_cli_regex_par_crypto/Cargo.toml', 'rt_cli_regex_par_crypto/src/main.rs', 'rt_deep_thinlto/Cargo.lock', 'rt_deep_thinlto/Cargo.toml', 'rt_deep_thinlto/src/main.rs', 'rt_http_h2_tls/Cargo.lock', 'rt_http_h2_tls/Cargo.toml', 'rt_http_h2_tls/src/main.rs', 'rt_rlib_tls_ovf/Cargo.lock', 'rt_rlib_tls_ovf/Cargo.toml', 'rt_rlib_tls_ovf/src/lib.rs', 'rt_sys_alt/Cargo.lock', 'rt_sys_alt/Cargo.toml', 'rt_sys_alt/src/main.rs', 'rt_tokio_tls_net/Cargo.lock', 'rt_tokio_tls_net/Cargo.toml', 'rt_tokio_tls_net/src/main.rs']", src)
if __name__ == "__main__":
    unittest.main()
