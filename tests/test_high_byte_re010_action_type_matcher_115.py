import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re010_action_type_matcher_115 as mod  # noqa: E402


class FakeImg:
    def __init__(self, code):
        self.code = bytes(code).ljust(16, b"\x90")

    def read(self, va, n):
        return self.code[va:va + n]


def dec(code):
    return mod.decode(FakeImg(code), 0)


class HighByteTests(unittest.TestCase):
    def test_movzx_from_high_byte_refused(self):
        # 0f b6 c4 = movzx eax, ah (not spl): outside the subset.
        with self.assertRaises(mod.Fault):
            dec([0x0f, 0xb6, 0xc4])
        with self.assertRaises(mod.Fault):
            dec([0x0f, 0xb6, 0xe7])  # movzx esp, bh

    def test_group80_high_byte_refused(self):
        # 80 c4 01 = add ah, 1; 80 fc 01 = cmp ah, 1 (not spl).
        with self.assertRaises(mod.Fault):
            dec([0x80, 0xc4, 0x01])
        with self.assertRaises(mod.Fault):
            dec([0x80, 0xfc, 0x01])

    def test_low_byte_forms_still_decode(self):
        ins = dec([0x0f, 0xb6, 0xc1])  # movzx eax, cl
        self.assertEqual((ins.op, ins.w), ("movzx", 8))
        ins = dec([0x80, 0xc1, 0x01])  # add cl, 1
        self.assertEqual((ins.op, ins.w), ("add", 8))
        ins = dec([0x0f, 0xb7, 0xc4])  # movzx eax, sp (word: no high byte)
        self.assertEqual((ins.op, ins.w), ("movzx", 16))

    def test_rex_low_byte_still_decodes(self):
        # 40 0f b6 c4 = movzx eax, spl; 40 80 c4 01 = add spl, 1.
        ins = dec([0x40, 0x0f, 0xb6, 0xc4])
        self.assertEqual((ins.op, ins.w), ("movzx", 8))
        ins = dec([0x40, 0x80, 0xc4, 0x01])
        self.assertEqual((ins.op, ins.w), ("add", 8))


if __name__ == "__main__":
    unittest.main()
