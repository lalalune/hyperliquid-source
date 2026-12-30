"""Regression: test_transport_4of4_dec24_unwind_wave2_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_transport_4of4_dec24_unwind_wave2_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'harness/async-greeting/Cargo.lock', 'harness/async-greeting/Cargo.toml', 'harness/blocking/Cargo.lock', 'harness/blocking/Cargo.toml', 'harness/blocking/src/lib.rs', 'harness/chunk-write/Cargo.lock', 'harness/chunk-write/Cargo.toml', 'harness/ip-semaphore/Cargo.lock', 'harness/ip-semaphore/Cargo.toml', 'harness/lock-drop/Cargo.lock', 'harness/lock-drop/Cargo.toml', 'harness/lock-profiles/Cargo.lock', 'harness/lock-profiles/Cargo.toml', 'harness/lz4-timing/Cargo.lock', 'harness/lz4-timing/Cargo.toml', 'harness/rate-buckets/Cargo.lock', 'harness/rate-buckets/Cargo.toml', 'harness/tcp-stream-polls/Cargo.lock', 'harness/tcp-stream-polls/Cargo.toml', 'offline.log', 'records.json', 'results.tsv', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
