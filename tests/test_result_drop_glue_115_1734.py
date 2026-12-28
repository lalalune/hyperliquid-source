"""Regression: test_result_drop_glue_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_result_drop_glue_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'allocator-shim.json', 'bodies.bin', 'bridge/Cargo.lock', 'bridge/Cargo.toml', 'bridge/b/Cargo.toml', 'bridge/b/src/main.rs', 'bridge/l/Cargo.toml', 'bridge/l/src/agents.rs', 'bridge/l/src/bridge.rs', 'bridge/l/src/lib.rs', 'bridge/l/src/records.rs', 'bridge/l/src/small.rs', 'bridge/l/src/votes.rs', 'bridge/u/Cargo.toml', 'bridge/u/src/lib.rs', 'build.sh', 'comparison.json', 'hyperevm/Cargo.lock', 'hyperevm/Cargo.toml', 'hyperevm/b/Cargo.toml', 'hyperevm/b/src/main.rs', 'hyperevm/l/Cargo.toml', 'hyperevm/l/src/lib.rs', 'hyperevm/l/src/node.rs', 'hyperevm/l/src/state.rs', 'hyperevm/p/Cargo.toml', 'hyperevm/p/src/lib.rs', 'hyperevm/u/Cargo.toml', 'hyperevm/u/src/lib.rs', 'replay.json', 'retained/bridge.rcgu.o', 'retained/hyperevm.rcgu.o', 'tikv-jemalloc-sys-decls/Cargo.toml', 'tikv-jemalloc-sys-decls/build.rs', 'tikv-jemalloc-sys-decls/src/env.rs', 'tikv-jemalloc-sys-decls/src/lib.rs', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
