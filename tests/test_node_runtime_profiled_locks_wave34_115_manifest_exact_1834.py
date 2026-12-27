"""Regression: test_node_runtime_profiled_locks_wave34_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node_runtime_profiled_locks_wave34_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'callers.py', 'cases.json', 'compare.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/sampler/Cargo.toml', 'harness/sampler/src/lib.rs', 'harness/src/chainreads.rs', 'harness/src/counted.rs', 'harness/src/freezes.rs', 'harness/src/installs.rs', 'harness/src/l1map.rs', 'harness/src/l1reads.rs', 'harness/src/lock.rs', 'harness/src/main.rs', 'harness/src/model.rs', 'harness/src/reads.rs', 'harness/src/tests.rs', 'harness/src/tracker.rs', 'harness/src/writes.rs', 'model.json', 'offline.log', 'records.json', 'result.json']", src)
if __name__ == "__main__":
    unittest.main()
