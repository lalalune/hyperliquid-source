"""Regression: test_node_runtime_delayed_builder_wave33_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node_runtime_delayed_builder_wave33_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'functions.json', 'model/Cargo.lock', 'model/Cargo.toml', 'model/base/Cargo.toml', 'model/base/src/lib.rs', 'model/hl/Cargo.toml', 'model/hl/src/main.rs', 'model/net_utils/Cargo.toml', 'model/net_utils/src/channel.rs', 'model/net_utils/src/lib.rs', 'model/node/Cargo.toml', 'model/node/src/channel.rs', 'model/node/src/lib.rs', 'model/node/src/node.rs', 'model/node/src/senders.rs', 'model/node/src/users.rs', 'offline.log', 'records.json', 'verify.py', 'withdrawn.json']", src)
if __name__ == "__main__":
    unittest.main()
