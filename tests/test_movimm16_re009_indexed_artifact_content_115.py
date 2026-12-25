import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re009_indexed_artifact_content_115 as target  # noqa: E402


class FakeImage(getattr(target, "Image", object)):
    def __init__(self, code, base=0x1000):
        self.base = base
        self.buf = bytes(code) + b"\xc3" + b"\x90" * 16
        self.cache = {}
        self.reloc = {}

    def read(self, va, n):
        off = va - self.base
        return self.buf[off : off + n]


class MovImm16CodecTests(unittest.TestCase):
    def test_66_b8_decodes_2_byte_imm_and_preserves_upper_48_bits(self):
        # 66 B8 34 12 = mov ax, 0x1234 (4 bytes, followed by ret 0xC3)
        img = FakeImage(b"\x66\xb8\x34\x12")
        ins = target.decode(img, img.base)
        self.assertEqual(ins.op, "movimm")
        self.assertEqual(ins.size, 2)
        self.assertEqual(ins.length, 4)
        self.assertEqual(ins.imm, 0x1234)

        m = target.Machine(img, {})
        m.regs[0] = 0x1122_3344_5566_7788
        m.run(img.base, limit=10)
        self.assertEqual(m.regs[0], 0x1122_3344_5566_1234)

        # 66 48 B8 ... = REX.W overrides 0x66 -> 8-byte immediate (11 bytes total)
        img64 = FakeImage(b"\x66\x48\xb8\x88\x77\x66\x55\x44\x33\x22\x11")
        ins64 = target.decode(img64, img64.base)
        self.assertEqual(ins64.size, 8)
        self.assertEqual(ins64.length, 11)
        self.assertEqual(ins64.imm, 0x1122_3344_5566_7788)


if __name__ == "__main__":
    unittest.main()
