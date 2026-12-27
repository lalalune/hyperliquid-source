"""Regression: test_node_runtime_peer_count_wave35_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node_runtime_peer_count_wave35_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'callers.py', 'cases.json', 'compare.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/sampler/Cargo.toml', 'harness/sampler/src/l1map.rs', 'harness/sampler/src/lib.rs', 'harness/src/main.rs', 'harness/src/peers.rs', 'model.json', 'offline.log', 'records.json', 'result.json']", src)
if __name__ == "__main__":
    unittest.main()
