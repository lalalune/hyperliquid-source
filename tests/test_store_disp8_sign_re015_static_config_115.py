import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re015_static_config_115 as target  # noqa: E402


class StoreDisp8Tests(unittest.TestCase):
    def test_negative_disp8_is_sign_extended(self):
        for modrm in (0x43, 0x4b, 0x53, 0x5b):
            self.assertEqual(target.copy_store(bytes((0x0f, 0x11, modrm, 0xf0))), (-16, 16))
            self.assertEqual(target.copy_store(bytes((0x0f, 0x11, modrm, 0x80))), (-128, 16))

    def test_non_negative_forms_are_unchanged(self):
        self.assertEqual(target.copy_store(bytes.fromhex("0f1103")), (0, 16))
        self.assertEqual(target.copy_store(bytes.fromhex("0f114310")), (16, 16))
        self.assertEqual(target.copy_store(bytes.fromhex("0f115b7f")), (127, 16))


if __name__ == "__main__":
    unittest.main()
