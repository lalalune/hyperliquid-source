"""Regression: test_node_runtime_gossip_spawn_wrapper_115.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_node_runtime_gossip_spawn_wrapper_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'build.sh', 'comparison.json', 'compiled.json', 'experiments.sh', 'model.bin', 'model/Cargo.lock', 'model/Cargo.toml', 'model/src/connections.rs', 'model/src/main.rs', 'offline.log', 'rebuild.py', 'rebuilt.bin', 'records.json', 'verify.py']", src)

if __name__ == "__main__":
    unittest.main()
