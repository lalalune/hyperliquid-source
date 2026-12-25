import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import abci_expanded_result115 as target  # noqa: E402


class CallDisp8Tests(unittest.TestCase):
    def test_negative_disp8_is_sign_extended(self):
        self.assertEqual(target.decode_transfer(0x1000, bytes.fromhex("ff53f8")), ("reg", -8))
        self.assertEqual(target.decode_transfer(0x1000, bytes.fromhex("ff5380")), ("reg", -128))

    def test_non_negative_disp8_is_unchanged(self):
        self.assertEqual(target.decode_transfer(0x548587b, bytes.fromhex("ff5320")), ("reg", 0x20))
        self.assertEqual(target.decode_transfer(0x1000, bytes.fromhex("ff537f")), ("reg", 0x7f))


if __name__ == "__main__":
    unittest.main()
