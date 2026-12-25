import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re015_abstraction_kind_codec_115 as target  # noqa: E402


class Group1Imm16Tests(unittest.TestCase):
    def decode(self, code):
        class Img:
            def read(self, va, n):
                return (code + b"\x90" * 16)[va - 0x1000:va - 0x1000 + n]
        return target.decode(Img(), 0x1000)

    def test_66_81_reads_two_bytes(self):
        ins = self.decode(bytes.fromhex("6681f93412" + "7504"))  # cmp cx, 0x1234 ; jne
        self.assertEqual((ins.op, ins.length, ins.size, ins.imm), ("cmp", 5, 2, 0x1234))
        ins = self.decode(bytes.fromhex("6681e100ff"))  # and cx, 0xff00
        self.assertEqual((ins.op, ins.length, ins.imm & 0xffff), ("and", 5, 0xff00))

    def test_other_widths_are_unchanged(self):
        for text, size, imm in (("81f978563412", 4, 0x12345678), ("4881f978563412", 8, 0x12345678),
                                ("664881f978563412", 8, 0x12345678), ("6683f9ff", 2, -1)):
            ins = self.decode(bytes.fromhex(text))
            self.assertEqual((ins.length, ins.size, ins.imm), (len(text) // 2, size, imm), text)


if __name__ == "__main__":
    unittest.main()
