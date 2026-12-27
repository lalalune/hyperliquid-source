"""Regression: test_node_runtime_wallet_key_loader_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node_runtime_wallet_key_loader_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]" if "self.assertEqual(sorted(line.split" in src else "assert sorted(line.split(None, 1)[1]", src)
        self.assertIn("['../../../tests/test_node_runtime_wallet_key_loader_115.py', 'README.md', 'build.sh', 'compiled.json', 'controls.py', 'offline.log', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/base/Cargo.toml', 'probe/base/src/lib.rs', 'probe/ecore/Cargo.toml', 'probe/ecore/src/lib.rs', 'probe/hl/Cargo.toml', 'probe/hl/src/main.rs', 'probe/kk/Cargo.toml', 'probe/kk/src/lib.rs', 'probe/node/Cargo.toml', 'probe/node/src/hl_node.rs', 'probe/node/src/lib.rs', 'rebuild.py', 'rebuilt.bin', 'records.json']", src)
if __name__ == "__main__":
    unittest.main()
