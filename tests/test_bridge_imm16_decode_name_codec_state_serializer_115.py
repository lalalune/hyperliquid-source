import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import bridge_event_name_codec_115 as codec
import bridge_state_serializer_115 as serializer


class FakeImage:
    def __init__(self, code):
        self.code = code + bytes(16)
        self.cache = {}

    def read(self, va, n):
        return self.code[va - 0x1000:va - 0x1000 + n]


def decode(module, code):
    return module.decode(FakeImage(code), 0x1000)


class MovImm16Decode115(unittest.TestCase):
    def test_opsize16_movimm_is_two_bytes(self):
        ins = decode(codec, bytes([0x66, 0xB8, 0x34, 0x12, 0xC3]))
        self.assertEqual((ins.op, ins.reg, ins.imm, ins.size, ins.length),
                         ("movimm", 0, 0x1234, 2, 4))

    def test_movimm32_and_64_controls(self):
        ins = decode(codec, bytes([0xB8, 0x78, 0x56, 0x34, 0x12]))
        self.assertEqual((ins.imm, ins.size, ins.length), (0x12345678, 4, 5))
        ins = decode(codec, bytes([0x48, 0xB8, 8, 7, 6, 5, 4, 3, 2, 1]))
        self.assertEqual((ins.imm, ins.size, ins.length), (0x0102030405060708, 8, 10))


class ImulImm16Decode115(unittest.TestCase):
    def test_opsize16_imul_imm_is_two_bytes(self):
        ins = decode(serializer, bytes([0x66, 0x69, 0xC0, 0x34, 0x12, 0xC3]))
        self.assertEqual((ins.op, ins.reg, ins.imm, ins.size, ins.length),
                         ("imul3", 0, 0x1234, 2, 5))

    def test_opsize16_imul_imm8_operand_size(self):
        ins = decode(serializer, bytes([0x66, 0x6B, 0xC0, 0xFF, 0xC3]))
        self.assertEqual((ins.op, ins.imm, ins.size, ins.length), ("imul3", -1, 2, 4))

    def test_imul32_and_64_controls(self):
        ins = decode(serializer, bytes([0x69, 0xC0, 0x78, 0x56, 0x34, 0x12]))
        self.assertEqual((ins.imm, ins.size, ins.length), (0x12345678, 4, 6))
        ins = decode(serializer, bytes([0x48, 0x69, 0xC0, 0x78, 0x56, 0x34, 0x12]))
        self.assertEqual((ins.imm, ins.size, ins.length), (0x12345678, 8, 7))


if __name__ == "__main__":
    unittest.main()
