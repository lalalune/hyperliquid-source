"""Regression: test_node_runtime_node_checkpoint_worker_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node_runtime_node_checkpoint_worker_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['../../../tests/test_node_runtime_node_checkpoint_worker_115.py', 'README.md', 'build.sh', 'compiled.json', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/base/Cargo.toml', 'probe/base/src/aws.rs', 'probe/base/src/command.rs', 'probe/base/src/fu.rs', 'probe/base/src/lib.rs', 'probe/base/src/retry.rs', 'probe/base/src/time.rs', 'probe/hl/Cargo.toml', 'probe/hl/src/main.rs', 'probe/node/Cargo.toml', 'probe/node/src/lib.rs', 'probe/node/src/node.rs', 'rebuild.py', 'rebuilt.bin', 'records.json']", src)
if __name__ == "__main__":
    unittest.main()
