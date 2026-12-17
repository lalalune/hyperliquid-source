from __future__ import annotations
import os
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


class Node115StorageReadRegistrationExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'research', 'work-items', 'RE-011-node115-storage-read-registration', 'verify.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        class _B(bytes):
            pass
        class _D(dict):
            pass
        class _S(str):
            pass
        _sm = {'.text': {'type': 1, 'address': 0, 'offset': 0, 'size': 4}}
        tool._exact_tables()
        with self.assertRaisesRegex(ValueError, 'must be an exact bool'):
            tool.require(1, _S('msg'))
        with self.assertRaisesRegex(ValueError, 'must be exact text'):
            tool.require(True, _S('msg'))
        with self.assertRaises(ValueError):
            tool.va_bytes(_B(b'abcd'), _sm, True, 2)
        with self.assertRaisesRegex(ValueError, 'must be an exact integer'):
            tool.va_bytes(b'abcd', _sm, True, 2)
        with self.assertRaisesRegex(ValueError, 'must be an exact dict'):
            tool.va_bytes(b'abcd', _D(_sm), 1, 2)
        with self.assertRaises(ValueError):
            tool.secmap(_B(bytes(64)))
        with self.assertRaisesRegex(ValueError, 'must be an exact bool'):
            tool.verify(b'abcd', 1, 0)
        with self.assertRaises(ValueError):
            tool.verify(_B(b'abcd'), False, True)
        self.assertIsNone(tool.require(True, 'msg'))
        self.assertEqual(tool.va_bytes(b'abcd', _sm, 1, 2), b'bc')



if __name__ == "__main__":
    unittest.main()
