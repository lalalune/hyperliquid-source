"""Regression: test_agy_wire_compact_decoders_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_agy_wire_compact_decoders_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/app/Cargo.toml', 'probe/app/src/main.rs', 'probe/dec_msig/Cargo.toml', 'probe/dec_msig/src/lib.rs', 'probe/dec_order/Cargo.toml', 'probe/dec_order/src/lib.rs', 'probe/support/Cargo.toml', 'probe/support/src/lib.rs', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
