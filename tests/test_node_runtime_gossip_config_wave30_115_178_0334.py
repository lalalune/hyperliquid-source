"""Regression: test_node_runtime_gossip_config_wave30_115.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node_runtime_gossip_config_wave30_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'functions.json', 'model/Cargo.lock', 'model/Cargo.toml', 'model/src/company.rs', 'model/src/main.rs', 'model/st/Cargo.toml', 'model/st/src/lib.rs', 'model/up/Cargo.toml', 'model/up/src/lib.rs', 'offline.log', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
