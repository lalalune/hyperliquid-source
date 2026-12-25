import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re010_content_flow_115  # noqa: E402
import re010_tag_or_content_key_115  # noqa: E402

MODS = (re010_tag_or_content_key_115, re010_content_flow_115)


class Img:
    def __init__(self, code):
        self.code = bytes(code)

    def read(self, va, n):
        return self.code[va:va + n].ljust(n, b"\x90")


def dec(mod, raw):
    return mod.decode(Img(raw), 0)


class Imm16Tests(unittest.TestCase):
    def test_mov_r_imm16(self):
        for mod in MODS:
            ins = dec(mod, [0x66, 0xB8, 0x34, 0x12])
            self.assertEqual((ins.op, ins.size, ins.w, ins.immlen, ins.b),
                             ("mov", 4, 16, 2, ("i", 0x1234)))
            ins = dec(mod, [0x66, 0xB8, 0x00, 0x80])
            self.assertEqual((ins.size, ins.b), (4, ("i", 0x8000)))

    def test_already_sized_arms_unchanged(self):
        for mod in MODS:
            ins = dec(mod, [0x66, 0x81, 0xC3, 0x34, 0x12])
            self.assertEqual((ins.op, ins.size, ins.immlen, ins.b), ("add", 5, 2, ("i", 0x1234)))
            ins = dec(mod, [0x66, 0xC7, 0xC3, 0x34, 0x12])
            self.assertEqual((ins.op, ins.size, ins.immlen, ins.b), ("mov", 5, 2, ("i", 0x1234)))
            ins = dec(mod, [0x66, 0x3D, 0x34, 0x12])
            self.assertEqual((ins.op, ins.size, ins.immlen, ins.b), ("cmp", 4, 2, ("i", 0x1234)))

    def test_imm32_controls_unchanged(self):
        for mod in MODS:
            ins = dec(mod, [0xB8, 0x78, 0x56, 0x34, 0x12])
            self.assertEqual((ins.size, ins.w, ins.immlen, ins.b), (5, 32, 4, ("i", 0x12345678)))

    def test_rex_w_controls_unchanged(self):
        for mod in MODS:
            ins = dec(mod, [0x48, 0xB8, 0x78, 0x56, 0x34, 0x12, 0, 0, 0, 0])
            self.assertEqual((ins.size, ins.w, ins.immlen, ins.b), (10, 64, 8, ("i", 0x12345678)))
            ins = dec(mod, [0x66, 0x48, 0xB8, 0x78, 0x56, 0x34, 0x12, 0, 0, 0, 0])
            self.assertEqual((ins.size, ins.w, ins.immlen, ins.b), (11, 64, 8, ("i", 0x12345678)))


if __name__ == "__main__":
    unittest.main()
