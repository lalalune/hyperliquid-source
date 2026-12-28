"""Regression: test_transport_runtime_logic_wave3_byte_matches_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_transport_runtime_logic_wave3_byte_matches_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'jem_serde/Cargo.lock', 'jem_serde/Cargo.toml', 'jem_serde/src/main.rs', 'licenses.json', 'records.json', 'std_bincode/encode_req.rs', 'std_bincode/encode_resp.rs', 'std_bincode/encode_status_peer.rs', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
