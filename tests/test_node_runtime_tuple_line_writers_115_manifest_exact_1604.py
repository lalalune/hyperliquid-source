"""Regression: test_node_runtime_tuple_line_writers_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node_runtime_tuple_line_writers_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['../../../tests/test_node_runtime_tuple_line_writers_115.py', 'README.md', 'build.sh', 'compiled.json', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/base/Cargo.toml', 'probe/base/src/lib.rs', 'probe/base/src/metrics.rs', 'probe/base/src/records.rs', 'probe/hl/Cargo.toml', 'probe/hl/src/main.rs', 'probe/itoa-1.0.11/Cargo.toml', 'probe/itoa-1.0.11/LICENSE-APACHE', 'probe/itoa-1.0.11/LICENSE-MIT', 'probe/itoa-1.0.11/src/lib.rs', 'probe/itoa-1.0.11/src/udiv128.rs', 'probe/node/Cargo.toml', 'probe/node/src/abci_latency_sampler.rs', 'probe/node/src/lib.rs', 'probe/node/src/pairs.rs', 'rebuild.py', 'rebuilt.bin', 'records.json']", src)
if __name__ == "__main__":
    unittest.main()
