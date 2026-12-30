"""Regression: test_bridge_i3917_compiled_instances_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_bridge_i3917_compiled_instances_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'build.sh', 'builds.tsv', 'capture.py', 'decisions.tsv', 'graph.json.xz', 'harness/drops/Cargo.lock', 'harness/drops/Cargo.toml.in', 'harness/drops/bin/Cargo.toml', 'harness/drops/bin/src/main.rs', 'harness/drops/lib/Cargo.toml', 'harness/drops/lib/src/lib.rs', 'harness/json/Cargo.lock', 'harness/json/Cargo.toml.in', 'harness/json/src/alloc.rs', 'harness/json/src/main.rs', 'harness/writers/Cargo.lock', 'harness/writers/Cargo.toml.in', 'harness/writers/base/Cargo.toml', 'harness/writers/base/src/l1_map.rs', 'harness/writers/base/src/lib.rs', 'harness/writers/src/lib.rs', 'harness/writers/src/main.rs', 'instances.json', 'instances.py', 'judge.py', 'link.sh', 'offline.log', 'placed.bin', 'reused.tsv', 'rows.json', 'types.tsv']", src)
if __name__ == "__main__":
    unittest.main()
