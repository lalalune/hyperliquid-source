"""Regression: test_evm_rpc_i3922_forwarder_and_limiter_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_evm_rpc_i3922_forwarder_and_limiter_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'build-codecs.sh', 'build-limiter.sh', 'codecs.json', 'codecs.log', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'limiter.json', 'limiter.log', 'limiter_profile.rs', 'objects.bin', 'offline.log', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
