"""Regression: test_node_runtime_replay_cold_quorum_load_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node_runtime_replay_cold_quorum_load_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'build.sh', 'experiments.py', 'model-replay-load.bin', 'model/Cargo.lock', 'model/Cargo.toml', 'model/node/Cargo.toml', 'model/node/src/lib.rs', 'model/node/src/main.rs', 'model/node/src/node.rs', 'offline.log', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
