"""Regression: test_node_runtime_home_node_gate_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node_runtime_home_node_gate_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'build.sh', 'comparison.json', 'compiled.json', 'experiments.sh', 'model.bin', 'model/Cargo.lock', 'model/Cargo.toml', 'model/hl/Cargo.toml', 'model/hl/src/main.rs', 'model/l1/Cargo.toml', 'model/l1/src/lib.rs', 'model/node/Cargo.toml', 'model/node/src/lib.rs', 'model/node/src/node.rs', 'offline.log', 'rebuild.py', 'rebuilt.bin', 'records.json', 'variant.py', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
