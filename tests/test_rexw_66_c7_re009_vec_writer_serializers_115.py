import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re009_vec_writer_serializers_115 as target  # noqa: E402


class RexwC7Tests(unittest.TestCase):
    def form(self, text):
        return target.decode2(bytes.fromhex(text) + b"\x90" * 16, 0x1000)

    def test_rexw_store_is_a_qword_with_imm32(self):
        for text, imm in (("6648c70078563412", 0x12345678), ("6649c700ffffffff", -1)):
            f = self.form(text)
            self.assertEqual((f["op"], f["len"], f["size"], f["imm"]), (0xc7, 8, 64, imm), text)

    def test_16_bit_stores_are_unchanged(self):
        for text in ("66c7003412", "6641c7003412"):
            f = self.form(text)
            self.assertEqual((f["op"], f["len"], f["size"], f["imm"]), (0xc7, len(text) // 2, 16, 0x1234), text)


if __name__ == "__main__":
    unittest.main()
