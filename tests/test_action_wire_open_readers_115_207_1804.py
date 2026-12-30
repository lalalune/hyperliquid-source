"""Regression: test_action_wire_open_readers_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_action_wire_open_readers_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'cases.json', 'compare.py', 'gas/build.sh', 'gas/harness/Cargo.lock', 'gas/harness/Cargo.toml', 'gas/harness/b/Cargo.toml', 'gas/harness/b/src/main.rs', 'gas/harness/l/Cargo.toml', 'gas/harness/l/src/lib.rs', 'gas/harness/l/src/v0.rs', 'multisig/bindings.json', 'multisig/build.sh', 'multisig/helpers.bin', 'multisig/main.rs', 'multisig/matched.log', 'multisig/matched.py', 'multisig/missing.json', 'multisig/missing.log', 'multisig/missing.py', 'multisig/trace.log', 'multisig/trace.py', 'offline.log', 'results.json']", src)
if __name__ == "__main__":
    unittest.main()
