"""Regression: test_hyper_fork_sweep_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_hyper_fork_sweep_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.json', 'census.py', 'harness/axum-cgu1/Cargo.lock', 'harness/axum-cgu1/Cargo.toml', 'harness/axum-cgu1/src/lib.rs', 'harness/axum-cgu1/src/main.rs', 'harness/f16-vtbin-cgu1/Cargo.lock', 'harness/f16-vtbin-cgu1/Cargo.toml', 'harness/f16-vtbin-cgu1/bin_h/Cargo.toml', 'harness/f16-vtbin-cgu1/bin_h/src/main.rs', 'harness/f16-vtbin-cgu1/lib_h/Cargo.toml', 'harness/f16-vtbin-cgu1/lib_h/src/lib.rs', 'harness/f16-vtbin/Cargo.lock', 'harness/f16-vtbin/Cargo.toml', 'harness/f16-vtbin/bin_h/Cargo.toml', 'harness/f16-vtbin/bin_h/src/main.rs', 'harness/f16-vtbin/lib_h/Cargo.toml', 'harness/f16-vtbin/lib_h/src/lib.rs', 'licenses.json', 'offline.log', 'reproduce.py', 'typeid.json', 'typeid_check.py']", src)
if __name__ == "__main__":
    unittest.main()
