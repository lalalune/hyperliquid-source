"""Regression: test_node_runtime_cli_structopt_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node_runtime_cli_structopt_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'build.sh', 'compiled.bin', 'offline.log', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/base/Cargo.toml', 'probe/base/src/lib.rs', 'probe/hl/Cargo.toml', 'probe/hl/src/main.rs', 'probe/node/Cargo.toml', 'probe/node/src/cli_types.rs', 'probe/node/src/hl_node.rs', 'probe/node/src/lib.rs', 'records.json', 'safe-main.rs', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
