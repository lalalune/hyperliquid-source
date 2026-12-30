"""Regression: test_transport_4of4_dec24_endpoint_getters_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_transport_4of4_dec24_endpoint_getters_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'exported.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/heap/Cargo.toml', 'harness/heap/lib.rs', 'harness/main.rs', 'harness/registry/Cargo.toml', 'harness/registry/keys.rs', 'harness/registry/lib.rs', 'harness/registry/lz4_stats.rs', 'harness/registry/tcp_stream.rs', 'harness/registry/traffic_recorder.rs', 'offline.log', 'records.json', 'results.tsv', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
