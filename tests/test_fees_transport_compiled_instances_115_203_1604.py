"""Regression: test_fees_transport_compiled_instances_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_fees_transport_compiled_instances_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'build.sh', 'builds.tsv', 'capture.py', 'decisions.tsv', 'fields46.py', 'fields46.tsv', 'graph.json.xz', 'harness/decode/Cargo.lock', 'harness/decode/Cargo.toml.in', 'harness/decode/src/alloc.rs', 'harness/decode/src/main.rs', 'harness/drops/Cargo.lock', 'harness/drops/Cargo.toml.in', 'harness/drops/bin/Cargo.toml', 'harness/drops/bin/src/alloc.rs', 'harness/drops/bin/src/main.rs', 'harness/drops/lib/Cargo.toml', 'harness/drops/lib/src/lib.rs', 'harness/encode/Cargo.lock', 'harness/encode/Cargo.toml.in', 'harness/encode/src/alloc.rs', 'harness/encode/src/l1_map.rs', 'harness/encode/src/main.rs', 'harness/encode/src/referrals.rs', 'harness/json/Cargo.lock', 'harness/json/Cargo.toml.in', 'harness/json/src/alloc.rs', 'harness/json/src/main.rs', 'harness/report/Cargo.lock', 'harness/report/Cargo.toml.in', 'harness/report/base/Cargo.toml', 'harness/report/base/src/lib.rs', 'harness/report/base/src/metrics.rs', 'harness/report/base/src/records.rs', 'harness/report/bin/Cargo.toml', 'harness/report/bin/src/alloc.rs', 'harness/report/bin/src/main.rs', 'instances.json', 'instances.py', 'judge.py', 'link.sh', 'offline.log', 'placed.bin', 'reused.tsv', 'rows.json']", src)
if __name__ == "__main__":
    unittest.main()
