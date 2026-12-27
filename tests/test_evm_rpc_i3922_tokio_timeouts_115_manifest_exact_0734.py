"""Regression: test_evm_rpc_i3922_tokio_timeouts_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_evm_rpc_i3922_tokio_timeouts_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'README.md', 'offline.log', 'records.json', 'objects.bin', 'objects.json', 'verify.py', 'extract.py', 'link.py', 'target.py', 'build.sh', 'Cargo.toml', 'Cargo.lock', 'src/main.rs', 'addresses.txt'}", src)

if __name__ == "__main__":
    unittest.main()
