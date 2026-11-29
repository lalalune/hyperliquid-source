from __future__ import annotations
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "research/work-items/RE-011-node115-storage-read-registration/verify.py"
spec = importlib.util.spec_from_file_location("node115_storage_read_registration_verify", SCRIPT)
verify_module = importlib.util.module_from_spec(spec)
assert spec and spec.loader
spec.loader.exec_module(verify_module)

class TestNode115StorageReadRegistration(unittest.TestCase):
    def test_registration_handoff_and_corruption_controls(self):
        result = verify_module.verify(self_test=True)
        self.assertEqual(result["authenticated_fdes"], 4)
        self.assertEqual(result["method"], "eth_getStorageAt")
        self.assertEqual(result["method_callback"], "0x2d018b0")
        self.assertEqual(result["registration_handoff"], "0x2f1bce0")
        self.assertEqual(result["negative_controls_rejected"], 3)

if __name__ == "__main__":
    unittest.main()
