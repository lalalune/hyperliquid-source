"""Regression: test_node_runtime_cold_quorum_closure_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_node_runtime_cold_quorum_closure_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'README.md', 'build.sh', 'verify.py', 'experiments.py', 'model-install-closure.bin', 'model-in-worker.bin', 'records.json', 'offline.log', 'model/Cargo.toml', 'model/Cargo.lock', 'model/l1/Cargo.toml', 'model/l1/src/lib.rs', 'model/node/Cargo.toml', 'model/node/src/lib.rs', 'model/hl/Cargo.toml', 'model/hl/src/main.rs'}", src)

if __name__ == "__main__":
    unittest.main()
