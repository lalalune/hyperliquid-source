"""Regression: test_node_runtime_gossip_config_fallback_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node_runtime_gossip_config_fallback_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'build.sh', 'experiments.sh', 'model.bin', 'model/Cargo.lock', 'model/Cargo.toml', 'model/ext/Cargo.toml', 'model/ext/src/lib.rs', 'model/node/Cargo.toml', 'model/node/src/file_tracker.rs', 'model/node/src/gossip_config.rs', 'model/node/src/limited_display.rs', 'model/node/src/main.rs', 'offline.log', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
