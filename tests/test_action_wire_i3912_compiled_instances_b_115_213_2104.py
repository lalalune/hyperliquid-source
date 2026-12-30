"""Regression: test_action_wire_i3912_compiled_instances_b_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_action_wire_i3912_compiled_instances_b_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'build.sh', 'builds.tsv', 'capture.py', 'decisions.tsv', 'graph.json.xz', 'harness/readers/Cargo.lock', 'harness/readers/Cargo.toml.in', 'harness/readers/readers/Cargo.toml.in', 'harness/readers/readers/src/lib.rs', 'harness/readers/src/bin/direct.rs', 'harness/readers/src/main.rs', 'harness/writers/Cargo.lock', 'harness/writers/Cargo.toml.in', 'harness/writers/src/bin/compact.rs', 'harness/writers/src/bin/containers.rs', 'harness/writers/src/bin/containers2.rs', 'harness/writers/src/bin/direct.rs', 'harness/writers/src/bin/extra_writers.rs', 'harness/writers/src/bin/indented.rs', 'harness/writers/src/bin/named.rs', 'harness/writers/src/bin/owned.rs', 'harness/writers/src/bin/pretty.rs', 'harness/writers/src/bin/sd_only.rs', 'harness/writers/src/bin/shared.rs', 'harness/writers/src/bin/vg_only.rs', 'harness/writers/src/bin/wide.rs', 'harness/writers/src/main.rs', 'instances.json', 'instances.py', 'judge.py', 'link.sh', 'offline.log', 'pairs.py', 'placed.bin', 'reused.tsv', 'rows.json']", src)
if __name__ == "__main__":
    unittest.main()
