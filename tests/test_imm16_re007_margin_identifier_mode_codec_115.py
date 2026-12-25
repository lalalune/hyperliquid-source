import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re007_margin_identifier_115  # noqa: E402
import re007_margin_mode_codec_115  # noqa: E402

TOOLS = (re007_margin_identifier_115, re007_margin_mode_codec_115)
VA = 0x1000


class FakeImage:
    def __init__(self, raw):
        self.data = bytes(raw) + bytes(16)
        self.cache = {}

    def read(self, va, count):
        return self.data[va - VA:va - VA + count]


def decode(tool, raw):
    return tool.decode(FakeImage(raw), VA)


class Imm16MarginMovTests(unittest.TestCase):
    def test_mov_r16_imm16_with_opsize_prefix(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # 66 B8 34 12 = mov ax, 0x1234 (4 bytes, not imm32)
                ins = decode(tool, [0x66, 0xB8, 0x34, 0x12, 0x90])
                self.assertEqual(
                    (ins.op, ins.reg, ins.imm, ins.size, ins.length),
                    ("movimm", 0, 0x1234, 2, 4),
                )
                # 66 BB FF FF = mov bx, 0xffff; next byte is a new insn
                ins = decode(tool, [0x66, 0xBB, 0xFF, 0xFF, 0x90])
                self.assertEqual(
                    (ins.op, ins.reg, ins.imm, ins.size, ins.length),
                    ("movimm", 3, 0xFFFF, 2, 4),
                )

    def test_mov_imm32_and_rex_w_controls_unchanged(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                ins = decode(tool, [0xB8, 0x78, 0x56, 0x34, 0x12])
                self.assertEqual(
                    (ins.op, ins.reg, ins.imm, ins.size, ins.length),
                    ("movimm", 0, 0x12345678, 4, 5),
                )
                ins = decode(
                    tool,
                    [0x48, 0xB8, 0x88, 0x77, 0x66, 0x55,
                     0x44, 0x33, 0x22, 0x11],
                )
                self.assertEqual(
                    (ins.op, ins.reg, ins.imm, ins.size, ins.length),
                    ("movimm", 0, 0x1122334455667788, 8, 10),
                )
                # 66 41 B8 .. = mov r8w, imm16 (REX.B without REX.W)
                ins = decode(tool, [0x66, 0x41, 0xB8, 0x34, 0x12])
                self.assertEqual(
                    (ins.op, ins.reg, ins.imm, ins.size, ins.length),
                    ("movimm", 8, 0x1234, 2, 5),
                )


if __name__ == "__main__":
    unittest.main()
