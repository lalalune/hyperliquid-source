"""Regression: test_evm_rpc_i3922_lock_scoped_rpc_handlers_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_evm_rpc_i3922_lock_scoped_rpc_handlers_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'build.sh', 'driver_crate/evm_rpc/src/evm_rpc.rs', 'driver_crate/main.rs', 'licenses.json', 'offline.log', 'rate_crate/count.rs', 'rate_crate/lib.rs', 'rate_crate/limited_display.rs', 'rate_crate/lock_id.rs', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
